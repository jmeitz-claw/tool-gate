"""Command normalization: extra candidate strings for denied_arg_patterns (scope "command").

A shell or interpreter can spell the same command many ways. ToolGate derives
additional *candidate forms* of a command string and matches denied patterns
against every form as well as the original text:

1. shell: shell quote removal. 'g''i''t' push, "g"it push and g\\it push become
   git push. Whitespace that was quoted (one shell word such as "git push") is
   kept inside that word, so quoting an argument does not create new word
   breaks. $'...' ANSI-C quoting is decoded. Nested code is normalized too:
   sh -c '...', eval, $(...), backticks and here-document bodies.
2. git: git global options between git and its subcommand are removed.
   git -C . push, git -c x=y push and git --git-dir=x --no-pager push become
   git push. Git configuration that runs a shell command (-c alias.x='!...',
   core.pager, core.fsmonitor, core.sshCommand, diff.external, ...) is also
   surfaced as its own candidate command.
3. literal: string literals inside list/tuple/array literals, and adjacent
   literals joined with '+', are joined with spaces, so
   subprocess.check_call(['git', 'push']) yields git push.

Candidates are only ever added. The original text is always matched too, so
normalization cannot weaken an existing check.
"""
from __future__ import annotations

import bisect
import re
from typing import Iterable, List, Optional, Tuple

MAX_NORM_CHARS = 200_000
# Long inputs are normalized on a prefix only; the full original text is always
# matched as well, so this only bounds the extra work normalization may add.
MAX_NORM_SCAN_CHARS = 32_000
_MAX_CANDIDATES = 64
_MAX_NEST = 4
_WORD_SEP = "\x1f"  # placeholder for whitespace inside one shell word

_PUNCT = frozenset(";&|()\n")
_WRAPPERS = frozenset({
    "env", "command", "exec", "builtin", "nohup", "time", "sudo", "doas", "nice",
    "ionice", "timeout", "stdbuf", "setsid", "xargs", "then", "do", "else",
    "if", "while", "until", "!", "{", "}",
})
_SHELLS = frozenset({"sh", "bash", "zsh", "dash", "ksh", "mksh", "ash", "busybox"})
_ASSIGN_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*\+?=")
_HEREDOC_RE = re.compile(r"(?<!<)<<(?!<)-?\s*(\\?)(['\"]?)([A-Za-z_][A-Za-z0-9_]*)\2")

_GIT_FLAGS = frozenset({
    "-p", "-P", "-h", "-v", "--paginate", "--no-pager", "--no-replace-objects",
    "--bare", "--literal-pathspecs", "--glob-pathspecs", "--noglob-pathspecs",
    "--icase-pathspecs", "--no-optional-locks", "--no-lazy-fetch", "--no-advice",
    "--html-path", "--man-path", "--info-path", "--version", "--help",
    "--exec-path",
})
_GIT_OPTS_WITH_ARG = frozenset({
    "-C", "-c", "--git-dir", "--work-tree", "--namespace", "--config-env",
    "--super-prefix", "--shallow-file", "--attr-source",
})
_GIT_OPTS_EQ = (
    "--git-dir=", "--work-tree=", "--namespace=", "--config-env=", "--exec-path=",
    "--super-prefix=", "--shallow-file=", "--attr-source=", "--list-cmds=",
)
_GIT_EXEC_CONFIG_RE = re.compile(
    r"(?i)^(?:alias\..+|core\.pager|core\.editor|core\.sshcommand|core\.fsmonitor|"
    r"sequence\.editor|diff\.external|credential\..*helper|"
    r".*\.(?:textconv|command|cmd)|pager\..+|browser\..+\.cmd|man\..+\.cmd|"
    r"guitool\..+\.cmd|mergetool\..+\.cmd|difftool\..+\.cmd|filter\..+\.(?:clean|smudge|process)|"
    r"trailer\..+\.command|gpg\.program|uploadpack\.packobjectshook|gc\.recentobjectshook)$"
)


class _Word:
    __slots__ = ("value", "quoted", "op")

    def __init__(self, value: str, quoted: bool, op: bool = False) -> None:
        self.value = value
        self.quoted = quoted
        self.op = op


def _decode_ansi_c(text: str, i: int) -> Tuple[str, int]:
    """Decode $'...' starting at text[i] == '$'. Return (decoded, next index)."""
    j = i + 2
    out: List[str] = []
    simple = {"n": "\n", "t": "\t", "r": "\r", "\\": "\\", "'": "'", '"': '"', "a": "\a",
              "b": "\b", "e": "\x1b", "E": "\x1b", "f": "\f", "v": "\v"}
    n = len(text)
    steps = 0
    while j < n:
        steps += 1
        if steps > n + 1:
            break
        ch = text[j]
        if ch == "'":
            return "".join(out), j + 1
        if ch == "\\" and j + 1 < n:
            nxt = text[j + 1]
            if nxt in simple:
                out.append(simple[nxt])
                j += 2
                continue
            if nxt == "x":
                m = re.match(r"[0-9A-Fa-f]{1,2}", text[j + 2:j + 4])
                if m:
                    out.append(chr(int(m.group(0), 16)))
                    j += 2 + len(m.group(0))
                    continue
            if nxt in "01234567":
                m = re.match(r"[0-7]{1,3}", text[j + 1:j + 4])
                if m:
                    out.append(chr(int(m.group(0), 8) & 0xFF))
                    j += 1 + len(m.group(0))
                    continue
            if nxt in ("u", "U"):
                width = 4 if nxt == "u" else 8
                m = re.match(r"[0-9A-Fa-f]{1,%d}" % width, text[j + 2:j + 2 + width])
                if m:
                    try:
                        out.append(chr(int(m.group(0), 16)))
                    except (ValueError, OverflowError):
                        pass
                    j += 2 + len(m.group(0))
                    continue
            out.append(nxt)
            j += 2
            continue
        out.append(ch)
        j += 1
    return "".join(out), n


def _match_paren(text: str, open_idx: int) -> int:
    """Index of the ')' matching text[open_idx] == '(' (best effort, quote aware)."""
    depth = 0
    i = open_idx
    n = len(text)
    quote: Optional[str] = None
    while i < n:
        prev = i
        c = text[i]
        if quote:
            if c == "\\" and quote == '"':
                i += 2
                continue
            if c == quote:
                quote = None
        elif c in "'\"":
            quote = c
        elif c == "\\":
            i += 2
            continue
        elif c == "(":
            depth += 1
        elif c == ")":
            depth -= 1
            if depth == 0:
                return i
        i += 1
        if i <= prev:
            break
    return n


def _lex(text: str) -> Tuple[List[_Word], List[str]]:
    """Split shell text into words (quotes removed) plus nested code snippets.

    Operators ; & | ( ) and newlines are returned as operator words.
    Raises ValueError on an unterminated quote.
    """
    words: List[_Word] = []
    nested: List[str] = []
    cur: List[str] = []
    quoted = False
    started = False
    i = 0
    n = len(text)
    steps = 0

    def flush() -> None:
        nonlocal cur, quoted, started
        if started:
            words.append(_Word("".join(cur), quoted))
        cur, quoted, started = [], False, False

    while i < n:
        # Progress guard: every pass consumes at least one character, so more
        # passes than characters means the scan stopped advancing. Give up on
        # normalization instead of looping.
        steps += 1
        if steps > n + 1:
            raise ValueError("lexer made no progress")
        ch = text[i]
        if ch in " \t\r":
            flush()
            i += 1
            continue
        if ch in _PUNCT:
            flush()
            if words and words[-1].op and words[-1].value == ch and ch in "&|;":
                words[-1].value = ch + ch
                i += 1
                continue
            words.append(_Word(ch, False, op=True))
            i += 1
            continue
        started = True
        if ch == "\\":
            if i + 1 < n:
                nxt = text[i + 1]
                if nxt != "\n":
                    cur.append(nxt)
                quoted = True
                i += 2
                continue
            quoted = True
            i += 1
            continue
        if ch == "'":
            j = text.find("'", i + 1)
            if j < 0:
                raise ValueError("unterminated single quote")
            cur.append(text[i + 1:j])
            quoted = True
            i = j + 1
            continue
        if ch == '"':
            j = i + 1
            quoted = True
            while j < n and text[j] != '"':
                prev = j
                c = text[j]
                if c == "\\" and j + 1 < n and text[j + 1] in '$`"\\\n':
                    if text[j + 1] != "\n":
                        cur.append(text[j + 1])
                    j += 2
                    continue
                if c == "$" and text.startswith("$", j) and text.startswith("$", j):
                    pass
                if c == "$" and j + 1 < n and text[j + 1] == "(":
                    end = _match_paren(text, j + 1)
                    nested.append(text[j + 2:end])
                    j = end + 1
                    cur.append(" ")
                    continue
                if c == "`":
                    end = text.find("`", j + 1)
                    if end < 0:
                        end = n
                    nested.append(text[j + 1:end])
                    j = end + 1
                    cur.append(" ")
                    continue
                cur.append(c)
                j += 1
                if j <= prev:
                    j = prev + 1
            if j >= n:
                raise ValueError("unterminated double quote")
            i = j + 1
            continue
        if ch == "$" and text.startswith("$'", i):
            decoded, j = _decode_ansi_c(text, i)
            cur.append(decoded)
            quoted = True
            i = j
            continue
        if ch == "$" and i + 1 < n and text[i + 1] == "(":
            end = _match_paren(text, i + 1)
            nested.append(text[i + 2:end])
            cur.append(" ")
            i = end + 1
            continue
        if ch == "`":
            end = text.find("`", i + 1)
            if end <= i:
                raise ValueError("unterminated backtick")
            nested.append(text[i + 1:end])
            cur.append(" ")
            i = end + 1
            continue
        cur.append(ch)
        i += 1
    flush()
    return words, nested


def _lex_lenient(text: str) -> Tuple[List[_Word], List[str]]:
    try:
        return _lex(text)
    except ValueError:
        cleaned = text.replace("'", "").replace('"', "")
        try:
            return _lex(cleaned)
        except ValueError:
            return [], []


def _render(words: Iterable[_Word]) -> str:
    out = []
    for w in words:
        if w.op:
            out.append(" ; ")
        elif any(c.isspace() for c in w.value):
            out.append(re.sub(r"\s+", _WORD_SEP, w.value))
        else:
            out.append(w.value)
    return " ".join(out).strip()


def _basename(word: str) -> str:
    return word.replace("\\", "/").rsplit("/", 1)[-1]


def _simple_commands(words: List[_Word]) -> List[List[_Word]]:
    cmds: List[List[_Word]] = []
    cur: List[_Word] = []
    for w in words:
        if w.op:
            if cur:
                cmds.append(cur)
            cur = []
        else:
            cur.append(w)
    if cur:
        cmds.append(cur)
    return cmds


def _command_index(cmd: List[_Word]) -> int:
    """Index of the command word, skipping wrappers and assignments."""
    i = 0
    steps = 0
    while i < len(cmd):
        steps += 1
        if steps > len(cmd) + 1:
            break
        before = i
        v = cmd[i].value
        if _ASSIGN_RE.match(v) and not cmd[i].quoted:
            i += 1
            continue
        if _basename(v) in _WRAPPERS:
            wrapper = _basename(v)
            i += 1
            while i < len(cmd) and cmd[i].value.startswith("-") and len(cmd[i].value) > 1:
                previ = i
                i += 1
                if i <= previ:
                    break
            if wrapper == "timeout" and i < len(cmd) and re.match(r"^[0-9.]+[smhd]?$", cmd[i].value):
                i += 1
            if i <= before:
                break
            continue
        break
    return i


def _nested_from_commands(cmds: List[List[_Word]]) -> List[str]:
    nested: List[str] = []
    for cmd in cmds:
        idx = _command_index(cmd)
        if idx >= len(cmd):
            continue
        name = _basename(cmd[idx].value)
        rest = cmd[idx + 1:]
        if name == "eval":
            if rest:
                nested.append(" ".join(w.value for w in rest))
            continue
        if name in _SHELLS:
            for k, w in enumerate(rest):
                v = w.value
                if v == "-c" or (v.startswith("-") and not v.startswith("--") and "c" in v[1:]):
                    if k + 1 < len(rest):
                        nested.append(rest[k + 1].value)
                    break
    return nested


def _heredoc_bodies(text: str) -> List[str]:
    bodies: List[str] = []
    lines = text.split("\n")
    for li, line in enumerate(lines):
        for m in _HEREDOC_RE.finditer(line):
            delim = m.group(3)
            body: List[str] = []
            for nxt in lines[li + 1:]:
                if nxt.strip() == delim:
                    break
                body.append(nxt)
            if body:
                bodies.append("\n".join(body))
    return bodies


def shell_forms(text: str, depth: int = 0) -> List[str]:
    """Return unquoted shell forms of text, including nested shell code."""
    words, nested = _lex_lenient(text)
    if not words:
        return []
    forms: List[str] = [_render(words)]
    if depth >= _MAX_NEST:
        return forms
    nested = list(nested) + _nested_from_commands(_simple_commands(words))
    if "<<" in text:
        nested.extend(_heredoc_bodies(text))
    for sub in nested:
        sub = sub.strip()
        if not sub or sub == text.strip():
            continue
        forms.extend(shell_forms(sub, depth + 1))
        forms.extend(literal_forms(sub))
    return forms


def _config_exec(kv: str) -> List[str]:
    if "=" not in kv:
        return []
    key, val = kv.split("=", 1)
    key = key.strip()
    if not _GIT_EXEC_CONFIG_RE.match(key):
        return []
    val = val.strip()
    if key.lower().startswith("alias."):
        if not val.startswith("!"):
            return []
        val = val[1:]
    return [val] if val else []


def _strip_git_globals(cmd: List[_Word]) -> Tuple[Optional[List[_Word]], List[str]]:
    """Remove git global options after the git word. Return (new cmd or None, exec config values)."""
    idx = _command_index(cmd)
    if idx >= len(cmd):
        return None, []
    if _basename(cmd[idx].value) not in ("git", "git.exe"):
        return None, []
    out = cmd[:idx] + [_Word("git", False)]
    execs: List[str] = []
    i = idx + 1
    removed = cmd[idx].value != "git"
    steps = 0
    before = i
    while i < len(cmd):
        steps += 1
        if steps > len(cmd) + 1:
            break
        before = i
        v = cmd[i].value
        if v == "--":
            removed = True
            i += 1
            break
        if not v.startswith("-") or v == "-":
            break
        if v in _GIT_OPTS_WITH_ARG:
            removed = True
            if v == "-c" and i + 1 < len(cmd):
                execs.extend(_config_exec(cmd[i + 1].value))
            i += 2
            continue
        if v.startswith("-c") and len(v) > 2 and not v.startswith("--"):
            removed = True
            execs.extend(_config_exec(v[2:]))
            i += 1
            continue
        if v.startswith("-C") and len(v) > 2:
            removed = True
            i += 1
            continue
        if v.startswith(_GIT_OPTS_EQ):
            removed = True
            i += 1
            continue
        if v in _GIT_FLAGS:
            removed = True
            i += 1
            continue
        break
    if i < before:
        i = before
    out.extend(cmd[i:])
    if not removed:
        return None, execs
    return out, execs


def _split_keep_ops(words: List[_Word]) -> List[List[_Word]]:
    groups: List[List[_Word]] = []
    cur: List[_Word] = []
    for w in words:
        if w.op:
            if cur:
                groups.append(cur)
            groups.append([w])
            cur = []
        else:
            cur.append(w)
    if cur:
        groups.append(cur)
    return groups


def git_forms(text: str, depth: int = 0) -> List[str]:
    """Forms with git global options removed, plus commands run via git config."""
    words, _nested = _lex_lenient(text)
    if not words:
        return []
    forms: List[str] = []
    rebuilt: List[_Word] = []
    changed = False
    execs: List[str] = []
    for group in _split_keep_ops(words):
        if group and group[0].op:
            rebuilt.extend(group)
            continue
        new, ex = _strip_git_globals(group)
        execs.extend(ex)
        if new is not None:
            changed = True
            rebuilt.extend(new)
        else:
            rebuilt.extend(group)
    if changed:
        forms.append(_render(rebuilt))
    if depth < _MAX_NEST:
        for ex in execs:
            forms.append(ex)
            forms.extend(shell_forms(ex, depth + 1))
            forms.extend(git_forms(ex, depth + 1))
            forms.extend(literal_forms(ex))
    return forms


_OPEN = {"[": "]", "(": ")", "{": "}"}


def _unescape_literal(body: str) -> str:
    if "\\" not in body:
        return body
    return re.sub(r"\\(.)", lambda m: {"n": "\n", "t": "\t"}.get(m.group(1), m.group(1)), body)


def _scan_literals(text: str) -> List[Tuple[int, int, str]]:
    """Linear scan for quoted string literals. Returns (start, end, body) spans.

    Triple quotes are tried first. A literal ends at the next matching quote;
    a backslash escapes the next character. Unterminated literals are skipped,
    and scanning resumes after the opening quote, so the scan is O(n) overall
    except for repeated failed searches, which are bounded by caching the
    position where each quote type last failed to close.
    """
    spans: List[Tuple[int, int, str]] = []
    i = 0
    n = len(text)
    unclosed = set()
    while i < n:
        prev = i
        ch = text[i]
        if ch not in "'\"":
            i += 1
            continue
        q = ch * 3 if text.startswith(ch * 3, i) else ch
        ql = len(q)
        if q in unclosed:
            i += ql
            continue
        j = i + ql
        end = -1
        while j < n:
            prevj = j
            c = text[j]
            if c == "\\":
                j += 2
                continue
            if c == ch and text.startswith(q, j):
                end = j
                break
            j += 1
            if j <= prevj:
                j = prevj + 1
        if end < 0:
            unclosed.add(q)
            i += ql
            continue
        spans.append((i, end + ql, text[i + ql:end]))
        i = end + ql
        if i <= prev:
            i = prev + 1
    return spans


def literal_forms(text: str) -> List[str]:
    """Join string literals inside list/array literals or concatenated with '+'."""
    if "'" not in text and '"' not in text:
        return []
    if len(text) > MAX_NORM_CHARS:
        return []
    spans = _scan_literals(text)
    if not spans:
        return []
    forms: List[str] = []
    # Map positions to literal index for bracket grouping.
    span_starts = [s for s, _e, _b in spans]
    # bracket groups: walk text, skipping literal bodies
    stack: List[Tuple[str, int]] = []
    groups: List[Tuple[int, int]] = []
    k = 0
    i = 0
    n = len(text)
    while i < n and len(groups) < 200:
        prev = i
        if k < len(spans) and spans[k][0] == i:
            i = spans[k][1]
            k += 1
            continue
        ch = text[i]
        if ch in _OPEN:
            stack.append((ch, i))
        elif ch in "])}":
            if stack and _OPEN[stack[-1][0]] == ch:
                _o, start = stack.pop()
                groups.append((start + 1, i))
        i += 1
        if i <= prev:
            i = prev + 1
    all_lists: List[str] = []
    for gs, ge in groups:
        lits = []
        for s, e, b in spans[bisect.bisect_left(span_starts, gs):]:
            if s >= ge:
                break
            if e <= ge:
                lits.append(b)
        if len(lits) >= 2 or (lits and "," in text[gs:ge]):
            vals = [_unescape_literal(x) for x in lits]
            forms.append(" ".join(vals))
            all_lists.extend(vals)
    if len(all_lists) >= 2:
        forms.append(" ".join(all_lists))
    # concatenation chains: literal (ws* '+' ws* literal)+
    idx = 0
    m = len(spans)
    while idx < m:
        previdx = idx
        chain = [spans[idx][2]]
        j = idx
        while j + 1 < m:
            between = text[spans[j][1]:spans[j + 1][0]]
            if between.strip() == "+":
                chain.append(spans[j + 1][2])
                j += 1
            else:
                break
        if len(chain) >= 2:
            forms.append("".join(_unescape_literal(x) for x in chain))
        idx = j + 1
        if idx <= previdx:
            idx = previdx + 1
    return forms


def command_candidate_forms(text: str) -> List[str]:
    """Additional candidate command strings derived from text (original not included)."""
    if not text or len(text) > MAX_NORM_CHARS:
        return []
    text = text[:MAX_NORM_SCAN_CHARS]
    out: List[str] = []
    seen = {text}

    def add(items: Iterable[str]) -> None:
        for it in items:
            if it:
                it = it.strip()
            if it and it not in seen and len(out) < _MAX_CANDIDATES:
                seen.add(it)
                out.append(it)

    try:
        shell = shell_forms(text)
        add(shell)
        add(git_forms(text))
        for s in shell:
            add(git_forms(s.replace(_WORD_SEP, " ")))
        lits = list(literal_forms(text))
        add(lits)
        for s in shell:
            more = literal_forms(s.replace(_WORD_SEP, " "))
            add(more)
            lits.extend(more)
        for lf in lits:
            add(shell_forms(lf))
            add(git_forms(lf))
    except (RecursionError, ValueError, IndexError):
        return out
    return out
