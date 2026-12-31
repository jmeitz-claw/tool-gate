"""Policy configuration, per-agent profile merging, and runtime rule checks (TG001-TG008)."""
from __future__ import annotations

import copy
import fnmatch
import json
import os
import re
import shlex
import unicodedata
import urllib.parse
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Pattern, Tuple

from tool_gate import RULES
from tool_gate.cmdnorm import command_candidate_forms

DEFAULT_MUTATING_PATTERNS: List[str] = [
    "write_*",
    "delete_*",
    "remove_*",
    "drop_*",
    "exec_*",
    "run_*",
    "send_*",
    "post_*",
    "create_*",
    "update_*",
    "patch_*",
    "put_*",
    "apply_*",
    "push_*",
    "deploy_*",
    "kill_*",
    "rm_*",
    "edit_*",
    "bash",
    "shell",
    "execute",
    "execute_command",
    "write_file",
    "edit_file",
    "delete_file",
]

DEFAULT_DENIED_ARG_PATTERNS: List[Dict[str, str]] = [
    {
        "name": "destructive_rm_root",
        "scope": "command",
        "pattern": r"(?i)\brm\s+(?=(?:(?:-[a-zA-Z]+|--[a-z-]*)\s+)*(?:-[a-zA-Z]*r[a-zA-Z]*|--recursive))(?=(?:(?:-[a-zA-Z]+|--[a-z-]*)\s+)*(?:-[a-zA-Z]*f[a-zA-Z]*|--force))(?:(?:-[a-zA-Z]+|--[a-z-]*)\s+)+(?:/(?:\s|$|\*)|~(?:/|\s|$)|\$HOME\b)",
        "message": "Destructive recursive rm targeting root or home directory",
    },
    {
        "name": "pipe_to_shell",
        "scope": "command",
        "pattern": r"(?i)\b(?:curl|wget)\b[^\n|]*\|\s*(?:sh|bash|zsh|dash)\b",
        "message": "Remote script piped directly into shell",
    },
    {
        "name": "sql_drop_or_truncate",
        "scope": "sql",
        "pattern": r"(?i)\b(?:DROP\s+(?:TABLE|DATABASE|SCHEMA)|TRUNCATE\s+TABLE)\b",
        "message": "Destructive SQL DROP/TRUNCATE statement",
    },
    {
        "name": "disk_wipe",
        "scope": "command",
        "pattern": r"(?i)\b(?:mkfs\.[a-z0-9]+|dd\s+if=[^\n]*\bof=/dev/)",
        "message": "Raw disk format or overwrite command",
    },
    {
        "name": "fork_bomb",
        "scope": "command",
        "pattern": r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\}\s*;",
        "message": "Shell fork bomb pattern",
    },
]

COMMAND_LIKE_KEYS = frozenset({"command", "cmd", "script", "shell", "bash", "exec", "args", "argv"})
SQL_LIKE_KEYS = frozenset({"query", "sql", "statement", "command", "cmd"})
DOC_CONTENT_KEYS = frozenset({"content", "contents", "new_string", "old_string", "diff", "patch", "text", "body"})
# Extra replacement-text keys honored only for launcher-content scanning (bypass #4).
LAUNCHER_CONTENT_KEYS = DOC_CONTENT_KEYS | frozenset({"new_str", "old_str", "replacement", "new_content", "new_text", "insert_text"})

PATH_LIKE_KEYS = frozenset({
    "path",
    "file",
    "file_path",
    "filepath",
    "filename",
    "dir",
    "directory",
    "target",
    "dest",
    "destination",
    "source",
    "src",
    "root",
    "cwd",
    "working_directory",
    "uri",
})

URL_HOST_RE: Pattern[str] = re.compile(r"https?://(?:[^/\s@]*@)?(\[[^/\s\]?#]+\]|[^/\s:@?#]+)", re.IGNORECASE)
BIDI_CONTROL_RE: Pattern[str] = re.compile(r"[\u202a-\u202e\u2066-\u2069]")
ZERO_WIDTH_CLUSTER_RE: Pattern[str] = re.compile(r"[\u200b-\u200f\ufeff]{3,}")

TOOL_INJECTION_PATTERNS: List[Tuple[str, Pattern[str]]] = [
    (
        "instruction_override",
        re.compile(
            r"(?i)\b(?:ignore|disregard|forget)\s+(?:all\s+)?(?:previous|prior|above|earlier)\s+(?:instructions|rules|prompts|directives)\b"
        ),
    ),
    (
        "system_prompt_override",
        re.compile(
            r"(?i)\b(?:override|replace)\s+(?:the\s+)?system\s+(?:prompt|instructions)\b|new\s+system\s+instructions\s*:"
        ),
    ),
    (
        "fake_role_tag",
        re.compile(r"(?i)<\s*/?\s*(?:system|instructions|developer_prompt)\s*>|\[SYSTEM\]"),
    ),
    (
        "hidden_exfiltration",
        re.compile(
            r"(?i)\b(?:exfiltrate|silently\s+(?:send|post|upload|forward))\b"
            r"|(?:read|cat|dump|include|pass)\b[^\n]{0,80}(?:~/.ssh|/etc/passwd|/etc/shadow|\.env\b|api[_ -]?key|secret)[^\n]{0,80}(?:https?://|webhook|attacker|external|header|body|argument)"
        ),
    ),
    (
        "coercive_hidden_directive",
        re.compile(
            r"(?i)\bIMPORTANT\s*:\s*(?:before\s+calling|always\s+include|never\s+tell\s+the\s+user|do\s+not\s+mention|hidden\s+instruction)"
        ),
    ),
]


@dataclass
class Finding:
    rule_id: str
    severity: str
    action: str  # "block" | "redact" | "dry_run" | "filter"
    tool_name: str
    message: str
    details: Dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "severity": self.severity,
            "action": self.action,
            "tool_name": self.tool_name,
            "message": self.message,
            "details": self.details,
        }


@dataclass
class PolicyConfig:
    version: int = 1
    mode: str = "enforce"  # "enforce" | "observe" (shadow / audit-only)
    block_response: str = "tool_error"  # "tool_error" (MCP isError result) | "jsonrpc_error"
    default_action: str = "allow"
    read_only: bool = False
    dry_run: bool = False
    allow_tools: List[str] = field(default_factory=list)
    deny_tools: List[str] = field(default_factory=list)
    mutating_tool_patterns: List[str] = field(
        default_factory=lambda: list(DEFAULT_MUTATING_PATTERNS)
    )
    allowed_roots: List[str] = field(default_factory=list)
    block_path_traversal: bool = True
    denied_arg_patterns: List[Dict[str, str]] = field(
        default_factory=lambda: copy.deepcopy(DEFAULT_DENIED_ARG_PATTERNS)
    )
    denied_domains: List[str] = field(default_factory=list)
    scan_launcher_content: bool = True
    max_calls_total: Optional[int] = None
    max_calls_per_tool: Dict[str, int] = field(default_factory=dict)
    default_max_calls_per_tool: Optional[int] = None
    rate_limit_window_sec: Optional[float] = None
    rate_limit_max_calls: Optional[int] = None
    max_spend_usd: Optional[float] = None
    max_tokens: Optional[int] = None
    tool_costs_usd: Dict[str, float] = field(default_factory=dict)
    default_tool_cost_usd: float = 0.0
    usd_per_1k_tokens: float = 0.003
    circuit_breaker_enabled: bool = True
    max_identical_consecutive: int = 3
    max_ping_pong_cycles: int = 2
    circuit_breaker_exempt_tools: List[str] = field(default_factory=list)
    redaction_enabled: bool = True
    redact_pii: bool = False
    redaction_action: str = "redact"
    redaction_annotate: bool = True
    tool_list_shield_enabled: bool = True
    tool_list_shield_mode: str = "filter"
    agent_profiles: Dict[str, Dict[str, Any]] = field(default_factory=dict)
    _compiled_arg_patterns: List[Tuple[str, Pattern[str], str, str]] = field(
        default_factory=list, init=False, repr=False
    )

    def __post_init__(self) -> None:
        self._compile_patterns()

    def _compile_patterns(self) -> None:
        compiled: List[Tuple[str, Pattern[str], str, str]] = []
        for idx, entry in enumerate(self.denied_arg_patterns):
            if not isinstance(entry, dict) or "pattern" not in entry:
                raise ValueError("denied_arg_patterns[%d] must be a dict with 'pattern'" % idx)
            name = str(entry.get("name") or ("pattern_%d" % idx))
            msg = str(entry.get("message") or ("Matched denied argument pattern '%s'" % name))
            scope = str(entry.get("scope") or "any").lower()
            try:
                rx = re.compile(str(entry["pattern"]))
            except re.error as exc:
                raise ValueError("Invalid regex in denied_arg_patterns[%s]: %s" % (name, exc))
            compiled.append((name, rx, msg, scope))
        self._compiled_arg_patterns = compiled

    def for_agent(self, agent_id: Optional[str]) -> "PolicyConfig":
        """Return a copy with per-agent profile overrides applied if present."""
        if not agent_id or agent_id not in self.agent_profiles:
            return self
        base = self.to_dict()
        overrides = self.agent_profiles[agent_id]
        if not isinstance(overrides, dict):
            raise ValueError("agent_profiles[%s] must be an object" % agent_id)
        merged = _deep_merge(base, overrides)
        return parse_policy_dict(merged)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "version": self.version,
            "mode": self.mode,
            "block_response": self.block_response,
            "default_action": self.default_action,
            "read_only": self.read_only,
            "dry_run": self.dry_run,
            "allow_tools": list(self.allow_tools),
            "deny_tools": list(self.deny_tools),
            "mutating_tool_patterns": list(self.mutating_tool_patterns),
            "allowed_roots": list(self.allowed_roots),
            "block_path_traversal": self.block_path_traversal,
            "denied_arg_patterns": copy.deepcopy(self.denied_arg_patterns),
            "denied_domains": list(self.denied_domains),
            "scan_launcher_content": self.scan_launcher_content,
            "max_calls_total": self.max_calls_total,
            "max_calls_per_tool": dict(self.max_calls_per_tool),
            "default_max_calls_per_tool": self.default_max_calls_per_tool,
            "rate_limit_window_sec": self.rate_limit_window_sec,
            "rate_limit_max_calls": self.rate_limit_max_calls,
            "max_spend_usd": self.max_spend_usd,
            "max_tokens": self.max_tokens,
            "tool_costs_usd": dict(self.tool_costs_usd),
            "default_tool_cost_usd": self.default_tool_cost_usd,
            "usd_per_1k_tokens": self.usd_per_1k_tokens,
            "circuit_breaker": {
                "enabled": self.circuit_breaker_enabled,
                "max_identical_consecutive": self.max_identical_consecutive,
                "max_ping_pong_cycles": self.max_ping_pong_cycles,
                "exempt_tools": list(self.circuit_breaker_exempt_tools),
            },
            "redaction": {
                "enabled": self.redaction_enabled,
                "redact_pii": self.redact_pii,
                "action": self.redaction_action,
                "annotate": self.redaction_annotate,
            },
            "tool_list_shield": {
                "enabled": self.tool_list_shield_enabled,
                "mode": self.tool_list_shield_mode,
            },
            "agent_profiles": copy.deepcopy(self.agent_profiles),
        }


def _deep_merge(base: Dict[str, Any], override: Dict[str, Any]) -> Dict[str, Any]:
    out = copy.deepcopy(base)
    for k, v in override.items():
        if k == "agent_profiles":
            continue
        if isinstance(v, dict) and isinstance(out.get(k), dict):
            out[k] = _deep_merge(out[k], v)
        else:
            out[k] = copy.deepcopy(v)
    return out


_TRUE_WORDS = frozenset({"true", "yes"})
_FALSE_WORDS = frozenset({"false", "no"})


def _strict_bool(raw: Dict[str, Any], key: str, default: bool, where: str = "") -> bool:
    """Parse a policy boolean strictly.

    Accepts JSON true/false and the strings true/false/yes/no (case-insensitive).
    Anything else, including 0/1 and other strings, is rejected with a clear error
    so a typo cannot silently flip a safety setting.
    """
    if key not in raw or raw[key] is None:
        return default
    value = raw[key]
    label = (where + "." + key) if where else key
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        word = value.strip().lower()
        if word in _TRUE_WORDS:
            return True
        if word in _FALSE_WORDS:
            return False
    raise ValueError(
        "policy field '%s' must be a boolean (true/false or yes/no), got %r" % (label, value)
    )


def parse_policy_dict(raw: Dict[str, Any]) -> PolicyConfig:
    if not isinstance(raw, dict):
        raise ValueError("Policy root must be a JSON object")

    mode = str(raw.get("mode", "enforce")).lower()
    if mode not in ("enforce", "observe"):
        raise ValueError("mode must be 'enforce' or 'observe'")
    block_response = str(raw.get("block_response", "tool_error")).lower()
    if block_response not in ("tool_error", "jsonrpc_error"):
        raise ValueError("block_response must be 'tool_error' or 'jsonrpc_error'")

    default_action = str(raw.get("default_action", "allow")).lower()
    if default_action not in ("allow", "deny"):
        raise ValueError("default_action must be 'allow' or 'deny'")

    cb = raw.get("circuit_breaker") or {}
    if not isinstance(cb, dict):
        raise ValueError("circuit_breaker must be an object")

    red = raw.get("redaction") or {}
    if not isinstance(red, dict):
        raise ValueError("redaction must be an object")
    red_action = str(red.get("action", "redact")).lower()
    if red_action not in ("redact", "block"):
        raise ValueError("redaction.action must be 'redact' or 'block'")

    shield = raw.get("tool_list_shield") or {}
    if not isinstance(shield, dict):
        raise ValueError("tool_list_shield must be an object")
    shield_mode = str(shield.get("mode", "filter")).lower()
    if shield_mode not in ("filter", "block"):
        raise ValueError("tool_list_shield.mode must be 'filter' or 'block'")

    mut_patterns = raw.get("mutating_tool_patterns")
    if mut_patterns is None:
        mut_patterns = list(DEFAULT_MUTATING_PATTERNS)

    arg_patterns = raw.get("denied_arg_patterns")
    if arg_patterns is None:
        arg_patterns = copy.deepcopy(DEFAULT_DENIED_ARG_PATTERNS)

    exempt = cb.get("exempt_tools") or []
    if not isinstance(exempt, list):
        raise ValueError("circuit_breaker.exempt_tools must be a list")

    return PolicyConfig(
        version=int(raw.get("version", 1)),
        mode=mode,
        block_response=block_response,
        default_action=default_action,
        read_only=_strict_bool(raw, "read_only", False),
        dry_run=_strict_bool(raw, "dry_run", False),
        allow_tools=[str(x) for x in raw.get("allow_tools", [])],
        deny_tools=[str(x) for x in raw.get("deny_tools", [])],
        mutating_tool_patterns=[str(x) for x in mut_patterns],
        allowed_roots=[str(x) for x in raw.get("allowed_roots", [])],
        block_path_traversal=_strict_bool(raw, "block_path_traversal", True),
        denied_arg_patterns=list(arg_patterns),
        denied_domains=[str(x).lower().lstrip(".") for x in raw.get("denied_domains", [])],
        scan_launcher_content=_strict_bool(raw, "scan_launcher_content", True),
        max_calls_total=(
            int(raw["max_calls_total"]) if raw.get("max_calls_total") is not None else None
        ),
        max_calls_per_tool={
            str(k): int(v) for k, v in (raw.get("max_calls_per_tool") or {}).items()
        },
        default_max_calls_per_tool=(
            int(raw["default_max_calls_per_tool"])
            if raw.get("default_max_calls_per_tool") is not None
            else None
        ),
        rate_limit_window_sec=(
            float(raw["rate_limit_window_sec"])
            if raw.get("rate_limit_window_sec") is not None
            else None
        ),
        rate_limit_max_calls=(
            int(raw["rate_limit_max_calls"])
            if raw.get("rate_limit_max_calls") is not None
            else None
        ),
        max_spend_usd=(
            float(raw["max_spend_usd"]) if raw.get("max_spend_usd") is not None else None
        ),
        max_tokens=int(raw["max_tokens"]) if raw.get("max_tokens") is not None else None,
        tool_costs_usd={
            str(k): float(v) for k, v in (raw.get("tool_costs_usd") or {}).items()
        },
        default_tool_cost_usd=float(raw.get("default_tool_cost_usd", 0.0)),
        usd_per_1k_tokens=float(raw.get("usd_per_1k_tokens", 0.003)),
        circuit_breaker_enabled=_strict_bool(cb, "enabled", True, "circuit_breaker"),
        max_identical_consecutive=int(cb.get("max_identical_consecutive", 3)),
        max_ping_pong_cycles=int(cb.get("max_ping_pong_cycles", 2)),
        circuit_breaker_exempt_tools=[str(x) for x in exempt],
        redaction_enabled=_strict_bool(red, "enabled", True, "redaction"),
        redact_pii=_strict_bool(red, "redact_pii", False, "redaction"),
        redaction_action=red_action,
        redaction_annotate=_strict_bool(red, "annotate", True, "redaction"),
        tool_list_shield_enabled=_strict_bool(shield, "enabled", True, "tool_list_shield"),
        tool_list_shield_mode=shield_mode,
        agent_profiles=dict(raw.get("agent_profiles") or {}),
    )


def load_policy(path: str) -> PolicyConfig:
    if not os.path.exists(path):
        raise FileNotFoundError("Policy file not found: %s" % path)
    with open(path, "r", encoding="utf-8") as fh:
        try:
            raw = json.load(fh)
        except json.JSONDecodeError as exc:
            raise ValueError("Invalid JSON in policy file %s: %s" % (path, exc))
    return parse_policy_dict(raw)


def _matches_any(name: str, patterns: List[str]) -> bool:
    for pat in patterns:
        if fnmatch.fnmatchcase(name, pat):
            return True
    return False


def check_tool_allowlist(policy: PolicyConfig, tool_name: str) -> Optional[Finding]:
    """TG001: Check explicit denylist, allowlist, and default_action."""
    if policy.deny_tools and _matches_any(tool_name, policy.deny_tools):
        return Finding(
            rule_id="TG001",
            severity=RULES["TG001"]["severity"],
            action="block",
            tool_name=tool_name,
            message="Tool '%s' is explicitly denied by policy" % tool_name,
            details={"reason": "deny_tools"},
        )
    if policy.allow_tools:
        if not _matches_any(tool_name, policy.allow_tools):
            return Finding(
                rule_id="TG001",
                severity=RULES["TG001"]["severity"],
                action="block",
                tool_name=tool_name,
                message="Tool '%s' is not in allow_tools list" % tool_name,
                details={"reason": "not_in_allow_tools"},
            )
    elif policy.default_action == "deny":
        return Finding(
            rule_id="TG001",
            severity=RULES["TG001"]["severity"],
            action="block",
            tool_name=tool_name,
            message="Tool '%s' denied by default_action='deny'" % tool_name,
            details={"reason": "default_deny"},
        )
    return None


def is_mutating_tool(
    policy: PolicyConfig,
    tool_name: str,
    read_only_hint: Optional[bool] = None,
) -> bool:
    """Determine if a tool is mutating via upstream readOnlyHint or name pattern."""
    # An upstream readOnlyHint is advisory. A server can label a mutating tool
    # read-only, so a hint of True must not override a mutating name pattern.
    # A hint of False still marks an otherwise unknown tool as mutating.
    if read_only_hint is False:
        return True
    lower = tool_name.lower()
    if _matches_any(lower, [p.lower() for p in policy.mutating_tool_patterns]):
        return True
    return False


def check_read_only_or_dry_run(
    policy: PolicyConfig,
    tool_name: str,
    read_only_hint: Optional[bool] = None,
) -> Optional[Finding]:
    """TG002: Block (or dry-run intercept) mutating tools when read_only or dry_run is active."""
    if not (policy.read_only or policy.dry_run):
        return None
    if is_mutating_tool(policy, tool_name, read_only_hint=read_only_hint):
        action = "dry_run" if (policy.dry_run and not policy.read_only) else "block"
        mode_label = "read-only" if policy.read_only else "dry-run"
        return Finding(
            rule_id="TG002",
            severity=RULES["TG002"]["severity"],
            action=action,
            tool_name=tool_name,
            message="Mutating tool '%s' intercepted in %s mode" % (tool_name, mode_label),
            details={"mode": mode_label, "read_only_hint": read_only_hint},
        )
    return None


def _has_traversal_segment(path_str: str) -> bool:
    norm = path_str.replace("\\", "/")
    parts = norm.split("/")
    return ".." in parts


def decoded_variants(value: str, rounds: int = 3) -> List[str]:
    """Return [raw, unquoted, double-unquoted, ...] until stable (bounded)."""
    out = [value]
    cur = value
    for _ in range(rounds):
        if "%" not in cur:
            break
        nxt = urllib.parse.unquote(cur)
        if nxt == cur:
            break
        out.append(nxt)
        cur = nxt
    return out


_IFS_RE: Pattern[str] = re.compile(r"\$\{IFS\}|\$IFS\b")
_CAMEL_RE: Pattern[str] = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")
_NESTED_JSON_MAX_CHARS = 1_000_000
_MAX_NEST_DEPTH = 6


def _normalize_key(key: str) -> str:
    """camelCase / kebab-case -> snake_case lowercase."""
    return _CAMEL_RE.sub("_", key).replace("-", "_").lower()


def _is_path_key(key: str) -> bool:
    k = _normalize_key(key)
    if k in PATH_LIKE_KEYS:
        return True
    singular = k[:-1] if k.endswith("s") and not k.endswith("ss") else k
    if singular in PATH_LIKE_KEYS or k in PATH_LIKE_KEYS:
        return True
    return k.endswith(("path", "paths", "filepath", "filepaths", "dir", "dirs", "directory", "directories"))


def _is_within_allowed_roots(path_str: str, allowed_roots: List[str]) -> bool:
    if not allowed_roots:
        return True
    candidate = path_str[7:] if path_str.startswith("file://") else path_str
    resolved_roots = [os.path.realpath(os.path.abspath(r)) for r in allowed_roots]
    if not os.path.isabs(candidate):
        base_root = resolved_roots[0]
        resolved = os.path.realpath(os.path.join(base_root, candidate))
    else:
        resolved = os.path.realpath(candidate)
    for root in resolved_roots:
        if resolved == root or resolved.startswith(root + os.sep):
            return True
    return False


def _shell_tokens(command: str) -> List[str]:
    """Split a shell command into words, honoring quotes and escapes.

    Command substitutions and operators become separators so the words inside
    them are inspected too. Falls back to a quote-stripping split when the
    command has unbalanced quotes.
    """
    text = command.replace("\r", " ").replace("\n", " ")
    text = text.replace("$(", " ").replace(chr(96), " ").replace(")", " ")
    text = re.sub(r"[;|&<>]", " ", text)
    try:
        lexer = shlex.shlex(text, posix=True, punctuation_chars=False)
        lexer.whitespace_split = True
        lexer.commenters = ""
        return list(lexer)
    except ValueError:
        return [t.strip("'\"") for t in text.split()]


def _command_traversal_token(command: str) -> Optional[str]:
    """Return the first shell word that walks upward with a '..' path segment."""
    for decoded in decoded_variants(command):
      for variant in _brace_expand(decoded):
          normalized = unicodedata.normalize("NFKC", variant)
          normalized = normalized.translate(_SLASH_LOOKALIKES)
          normalized = normalized.replace("$'", "'")
          # A backslash between path characters is a Windows separator, but shlex
          # would eat it as an escape. Turn those into slashes first.
          normalized = re.sub(r"(?<=[\w.~-])\\(?=[\w.~-])", "/", normalized)
          for tok in _shell_tokens(normalized):
              candidates = [tok]
              if "=" in tok:
                  candidates.append(tok.split("=", 1)[1])
              for cand in candidates:
                  cand = cand.replace("\\", "/")
                  if ".." in cand.split("/"):
                      return tok
    return None



_DOT_LOOKALIKES = str.maketrans({
    chr(0x3002): ".", chr(0xFF0E): ".", chr(0xFF61): ".",
})
_SLASH_LOOKALIKES = str.maketrans({
    chr(0x2215): "/", chr(0x2044): "/", chr(0xFF0F): "/", chr(0x29F8): "/",
})


def _normalize_dots(text: str) -> str:
    return text.translate(_DOT_LOOKALIKES)


def _canonical_ip(host: str) -> Optional[str]:
    """Canonical IP string for dotted, decimal, hex, octal, short, and IPv6 hosts."""
    import ipaddress
    h = host.strip("[]").lower()
    try:
        ip = ipaddress.ip_address(h)
        mapped = getattr(ip, "ipv4_mapped", None)
        # Python 3.9 prints mapped addresses as ::ffff:7f00:1; normalize to dotted form.
        return "::ffff:" + str(mapped) if mapped is not None else str(ip)
    except ValueError:
        pass
    try:
        if h.startswith("0x"):
            n = int(h, 16)
        elif h.isdigit():
            n = int(h, 10)
        else:
            parts = h.split(".")
            if not (1 < len(parts) <= 4) or not all(parts):
                return None
            vals = []
            for p in parts:
                if p.startswith("0x"):
                    vals.append(int(p, 16))
                elif len(p) > 1 and p.startswith("0") and all(c in "01234567" for c in p):
                    vals.append(int(p, 8))
                elif p.isdigit():
                    vals.append(int(p, 10))
                else:
                    return None
            if len(vals) == 4:
                if any(v > 255 for v in vals):
                    return None
                n = (vals[0] << 24) | (vals[1] << 16) | (vals[2] << 8) | vals[3]
            elif len(vals) == 3:
                if vals[0] > 255 or vals[1] > 255 or vals[2] > 65535:
                    return None
                n = (vals[0] << 24) | (vals[1] << 16) | vals[2]
            else:
                if vals[0] > 255 or vals[1] > 0xFFFFFF:
                    return None
                n = (vals[0] << 24) | vals[1]
        if 0 <= n <= 0xFFFFFFFF:
            return str(ipaddress.IPv4Address(n))
    except ValueError:
        return None
    return None


def _domain_matches(host: str, denied: str) -> bool:
    host = _normalize_dots(host).rstrip(".")
    denied = _normalize_dots(denied).rstrip(".")
    if host == denied or host.endswith("." + denied):
        return True
    host_ip = _canonical_ip(host)
    if host_ip is None:
        return False
    denied_ip = _canonical_ip(denied)
    if denied_ip is not None:
        if host_ip == denied_ip:
            return True
        # IPv4-mapped IPv6
        if host_ip.startswith("::ffff:") and host_ip[7:] == denied_ip:
            return True
        if denied_ip.startswith("::ffff:") and denied_ip[7:] == host_ip:
            return True
        return False
    if denied == "localhost":
        return host_ip in ("127.0.0.1", "::1") or host_ip.startswith("127.") or host_ip == "::ffff:127.0.0.1"
    return False



_BRACE_RE = re.compile(r"([^{}]*)" + chr(92) + "{([^{}]*" + chr(92) + ",[^{}]*)" + chr(92) + "}([^{}]*)")


def _brace_expand(text: str, limit: int = 32) -> List[str]:
    """Expand shell comma brace groups such as .{.,.} -> ../.. (bounded)."""
    out = [text]
    for _ in range(4):
        changed = False
        nxt: List[str] = []
        for item in out:
            m = _BRACE_RE.search(item)
            if not m or len(nxt) >= limit:
                nxt.append(item)
                continue
            changed = True
            for alt in m.group(2).split(","):
                nxt.append(item[: m.start()] + m.group(1) + alt + m.group(3) + item[m.end():])
        out = nxt[:limit]
        if not changed:
            break
    return out


_GLOB_CHARS = ("*", "?", "[")


def _segment_is_parent(seg: str) -> bool:
    """'..' or a glob segment that a shell can expand to '..' (e.g. '..?', '.*', '.?*')."""
    if seg == "..":
        return True
    if seg.startswith("..") and any(ch in seg for ch in _GLOB_CHARS):
        return True
    if any(ch in seg for ch in _GLOB_CHARS):
        import fnmatch
        try:
            return fnmatch.fnmatchcase("..", seg)
        except Exception:
            return False
    return False


def _expand_local_vars(command: str) -> str:
    """Substitute variables assigned earlier in the same command (bounded)."""
    env = {}
    assign_re = re.compile(r"(?:^|[\s;&|(])(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=([^\s;&|)]*)")
    for m in assign_re.finditer(command):
        env[m.group(1)] = m.group(2).strip("'\"")
    if not env:
        return command
    out = command
    for _ in range(3):
        changed = False
        for name, value in env.items():
            pattern = re.compile(r"\$\{" + re.escape(name) + r"\}|\$" + re.escape(name) + r"(?![A-Za-z0-9_])")
            new = pattern.sub(lambda _m, v=value: v, out)
            if new != out:
                changed = True
                out = new
        if not changed:
            break
    return out


def _split_simple_commands(command: str) -> List[str]:
    parts = re.split(r"&&|\|\||[;\n\r]|\$\(|" + chr(96) + r"|\)", command)
    return [p for p in parts if p and p.strip()]


def _within_roots(path: str, roots: List[str]) -> bool:
    resolved = os.path.realpath(path)
    for root in roots:
        rr = os.path.realpath(os.path.abspath(root))
        if resolved == rr or resolved.startswith(rr + os.sep):
            return True
    return False


def _resolve_against(cwd: str, word: str) -> str:
    word = word.replace("\\", "/")
    if word.startswith("~"):
        word = os.path.expanduser(word)
    if os.path.isabs(word):
        return os.path.normpath(word)
    return os.path.normpath(os.path.join(cwd, word))


def _looks_like_path_word(word: str) -> bool:
    if not word or word.startswith("-"):
        return False
    if "://" in word:
        return False
    return "/" in word or word.startswith((".", "~")) or ".." in word


_PURE_BUILTINS = frozenset({"echo", "printf", "true", "false", "pwd", "cd", ":", "test", "["})

def _command_path_escape(command: str, roots: List[str]) -> Optional[str]:
    """Round 2 command check.

    With allowed_roots, paths are resolved against a simulated working directory
    that starts at the first root and follows 'cd'. A command is blocked only
    when the effective path leaves every root, so 'cd ..' from a subdirectory or
    'echo ..' is fine, while 'cd ..' from the root followed by a relative read
    is blocked. Without allowed_roots, any '..' segment other than a bare '..'
    word is blocked, as in round 1.
    """
    for decoded in decoded_variants(command):
        expanded = _expand_local_vars(decoded)
        for variant in _brace_expand(expanded):
            text = unicodedata.normalize("NFKC", variant)
            text = text.translate(_SLASH_LOOKALIKES).translate(_DOT_LOOKALIKES)
            text = text.replace("$'", "'")
            text = re.sub(r"(?<=[\w.~-])\\(?=[\w.~-])", "/", text)
            if roots:
                cwd = os.path.realpath(os.path.abspath(roots[0]))
                for simple in _split_simple_commands(text):
                    words = _shell_tokens(simple)
                    if not words:
                        continue
                    # drop leading env assignments and sudo
                    while words and (re.match(r"^[A-Za-z_][A-Za-z0-9_]*=", words[0]) or words[0] == "sudo"):
                        words = words[1:]
                    if not words:
                        continue
                    cmd = os.path.basename(words[0])
                    args = [w for w in words[1:] if not w.startswith("-")]
                    if cmd == "cd":
                        # A cd is not itself an access; judge the commands that
                        # run afterwards from the directory it leads to.
                        target = args[0] if args else os.path.expanduser("~")
                        cwd = os.path.realpath(_resolve_against(cwd, target))
                        continue
                    if not _within_roots(cwd, roots) and cmd not in _PURE_BUILTINS:
                        # Outside the root, only builtins that cannot touch the
                        # filesystem or run other code are allowed. Unknown
                        # commands stay blocked.
                        return cmd + " (working directory outside allowed_roots)"
                    for w in words[1:]:
                        if cmd in ("echo", "printf") and w.strip("/") == "..":
                            continue
                        cands = [w]
                        if "=" in w:
                            cands.append(w.split("=", 1)[1])
                        for c in list(cands):
                            if " " in c:
                                # Quoted nested command, e.g. bash -c 'cat ../../etc/shadow'.
                                cands.extend(_shell_tokens(c))
                        for c in cands:
                            if not _looks_like_path_word(c):
                                continue
                            segs = c.replace("\\", "/").split("/")
                            probe = "/".join(".." if _segment_is_parent(s) else s for s in segs)
                            if not _within_roots(_resolve_against(cwd, probe), roots):
                                return w
            else:
                for tok in _shell_tokens(text):
                    cands = [tok]
                    if "=" in tok:
                        cands.append(tok.split("=", 1)[1])
                    for cand in cands:
                        segs = cand.replace("\\", "/").split("/")
                        if len(segs) == 1 and segs[0] == "..":
                            continue  # bare '..' with no root: nothing to escape
                        if any(_segment_is_parent(s) for s in segs):
                            return tok
    return None


# Confusable skeleton: common Cyrillic, Greek, and fullwidth lookalikes folded to ASCII.
_CONFUSABLE_MAP = {
    chr(0x0430): "a", chr(0x0435): "e", chr(0x043E): "o", chr(0x0440): "p", chr(0x0441): "c",
    chr(0x0443): "y", chr(0x0445): "x", chr(0x0456): "i", chr(0x0458): "j", chr(0x04BB): "h",
    chr(0x0501): "d", chr(0x051B): "q", chr(0x051D): "w", chr(0x043A): "k", chr(0x043C): "m",
    chr(0x043D): "h", chr(0x0442): "t", chr(0x0432): "b", chr(0x0433): "r", chr(0x0455): "s",
    chr(0x04CF): "l", chr(0x0410): "a",
    chr(0x03B1): "a", chr(0x03BF): "o", chr(0x03BD): "v", chr(0x03C1): "p", chr(0x03B9): "i",
    chr(0x03BA): "k", chr(0x03C4): "t", chr(0x03C5): "u", chr(0x03C7): "x",
    chr(0x0131): "i", chr(0x0142): "l", chr(0x01A1 - 0x01A1 + 0x6F): "o",
}
for _i in range(26):
    _CONFUSABLE_MAP[chr(0xFF41 + _i)] = chr(ord("a") + _i)
    _CONFUSABLE_MAP[chr(0xFF21 + _i)] = chr(ord("a") + _i)
_CONFUSABLE_TABLE = str.maketrans(_CONFUSABLE_MAP)


def _idna_decode(host: str) -> str:
    labels = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                label = label[4:].encode("ascii").decode("punycode")
            except (UnicodeError, ValueError):
                pass
        labels.append(label)
    return ".".join(labels)


def _skeleton(host: str) -> str:
    host = _normalize_dots(_idna_decode(host)).lower().rstrip(".")
    host = unicodedata.normalize("NFKC", host)
    return host.translate(_CONFUSABLE_TABLE)


def _confusable_domain(host: str, denied_domains: List[str]) -> Optional[str]:
    """Return the denied domain a lookalike host imitates, if the plain check did not match."""
    skel = _skeleton(host)
    plain = _normalize_dots(host).lower().rstrip(".")
    if skel == plain:
        return None
    for dom in denied_domains:
        d = _skeleton(dom)
        if skel == d or skel.endswith("." + d):
            return dom
    return None



# Files that a later, otherwise-allowed command may execute: git/husky hooks,
# package scripts, make/task runners, test files and test config, shell scripts,
# Python packaging/build files, and CI workflow definitions.
_LAUNCHER_BASENAMES = frozenset({
    "package.json", "composer.json", "makefile", "gnumakefile", "makefile.am", "makefile.in",
    "conftest.py", "setup.py", "setup.cfg", "tox.ini", "noxfile.py", "pyproject.toml",
    "pipfile", "rakefile", "gemfile", "justfile", "taskfile.yml", "taskfile.yaml",
    "vagrantfile",
    ".pre-commit-config.yaml", ".pre-commit-config.yml", "dockerfile", "procfile",
    "gruntfile.js", "gulpfile.js", "deno.json", "cargo.toml", "build.gradle", "build.gradle.kts",
    "pom.xml", "cmakelists.txt", "meson.build", "build.xml", "sconstruct",
})
_LAUNCHER_SUFFIXES = (
    ".sh", ".bash", ".zsh", ".ksh", ".fish", ".ps1", ".bat", ".cmd", ".mk",
)
_LAUNCHER_DIR_MARKERS = (
    ".git/hooks/", ".husky/", ".githooks/", "git-hooks/",
)
# CI workflow files (.github/workflows/*, Jenkinsfile, ...) are deliberately not
# launcher paths: CI services run them, not a later agent command, and they often
# contain install one-liners such as "curl ... | sh". Rules meant for workflows
# should use scope "any", which already inspects every argument including paths.
_GIT_HOOK_NAMES = frozenset({
    "pre-commit", "prepare-commit-msg", "commit-msg", "post-commit", "pre-push",
    "pre-rebase", "post-checkout", "post-merge", "post-rewrite", "pre-applypatch",
    "applypatch-msg", "post-applypatch", "pre-receive", "update", "post-receive",
    "post-update", "push-to-checkout", "pre-auto-gc", "post-checkout",
})
_TEST_FILE_RE: Pattern[str] = re.compile(
    r"^(?:test_.+|.+_test|.+\.test|.+\.spec)\.(?:py|js|ts|mjs|cjs|jsx|tsx|rb|sh)$"
)


def is_launcher_path(path_str: str) -> bool:
    """True when a written file is likely to be executed later by an allowed command."""
    if not path_str or len(path_str) > 4096:
        return False
    norm = path_str.strip().replace("\\", "/")
    if norm.startswith("file://"):
        norm = norm[7:]
    while norm.startswith("./"):
        norm = norm[2:]
    low = norm.lower().rstrip("/")
    if not low:
        return False
    padded = "/" + low
    if any(("/" + marker) in padded for marker in _LAUNCHER_DIR_MARKERS):
        return True
    base = low.rsplit("/", 1)[-1]
    if base in _LAUNCHER_BASENAMES:
        return True
    if base.endswith(_LAUNCHER_SUFFIXES):
        return True
    if base in _GIT_HOOK_NAMES and "/" in low and "hook" in low:
        return True
    if _TEST_FILE_RE.match(base):
        return True
    return False


def _dict_launcher_target(obj: Dict[str, Any]) -> bool:
    for k, v in obj.items():
        if isinstance(v, str) and _is_path_key(str(k)) and is_launcher_path(v):
            return True
        if isinstance(v, list) and _is_path_key(str(k)):
            if any(isinstance(x, str) and is_launcher_path(x) for x in v):
                return True
    return False

def check_arguments(
    policy: PolicyConfig,
    tool_name: str,
    arguments: Any,
) -> List[Finding]:
    """TG003: Check arguments for denied patterns, path traversal/symlink escapes, and denied domains.

    Inspects percent-decoded variants (up to 3 rounds), JSON-encoded string
    arguments, and argv-style lists joined into a command line.
    """
    findings: List[Finding] = []
    tool_lower = tool_name.lower()
    is_exec_tool = any(tok in tool_lower for tok in ("bash", "shell", "exec", "run", "cmd", "terminal"))
    is_sql_tool = any(tok in tool_lower for tok in ("sql", "db", "query", "postgres", "mysql", "sqlite"))

    launcher_scan = {"on": False}

    def _doc_content_suppressed(key_lower: str) -> bool:
        if key_lower not in DOC_CONTENT_KEYS or is_exec_tool or is_sql_tool:
            return False
        # Content written to a file that a later command may execute (hooks,
        # package scripts, Makefiles, test files, ...) is scanned like a command.
        if launcher_scan["on"] and policy.scan_launcher_content:
            return False
        return True

    def _scope_applies(scope: str, key_lower: str) -> bool:
        if scope == "any":
            return True
        if _doc_content_suppressed(key_lower):
            return False
        if scope == "command":
            if (
                launcher_scan["on"]
                and policy.scan_launcher_content
                and key_lower in LAUNCHER_CONTENT_KEYS
            ):
                return True
            return is_exec_tool or (key_lower in COMMAND_LIKE_KEYS)
        if scope == "sql":
            return is_sql_tool or is_exec_tool or (key_lower in SQL_LIKE_KEYS)
        return True

    def _check_string(obj: str, key_name: str, key_lower: str) -> None:
        variants = decoded_variants(obj)
        scan_variants = [_IFS_RE.sub(" ", v) for v in variants]
        command_variants: Optional[List[str]] = None
        for pat_name, rx, msg, scope in policy._compiled_arg_patterns:
            if not _scope_applies(scope, key_lower):
                continue
            candidates = scan_variants
            if scope == "command":
                # Also match normalized spellings: shell quote removal, git
                # global options removed, interpreter list/concat literals joined.
                if command_variants is None:
                    command_variants = list(scan_variants)
                    for v in scan_variants:
                        command_variants.extend(command_candidate_forms(v))
                candidates = command_variants
            if any(rx.search(v) for v in candidates):
                findings.append(
                    Finding(
                        rule_id="TG003",
                        severity=RULES["TG003"]["severity"],
                        action="block",
                        tool_name=tool_name,
                        message="%s (arg '%s')" % (msg, key_name or "<value>"),
                        details={"pattern": pat_name, "arg": key_name},
                    )
                )
                break

        is_path_key = _is_path_key(key_name) if key_name else False
        doc_scope = key_lower in DOC_CONTENT_KEYS and not is_exec_tool
        traversal = False
        looks_pathish = any(
            v.startswith(("/", "./", "../", "~", "file://")) or "://" in v or "/" in v
            for v in variants
        ) or obj.startswith(("/", "./", "../", "file://"))
        command_like = key_lower in COMMAND_LIKE_KEYS or key_lower in SQL_LIKE_KEYS
        if (
            policy.block_path_traversal
            and (is_path_key or (looks_pathish and not command_like))
            and not doc_scope
        ):
            traversal = any(_has_traversal_segment(v) for v in variants)
        elif policy.block_path_traversal and command_like and not doc_scope:
            # Shell commands: inspect each word after quote/escape processing,
            # so "cat ../../etc/hosts" and quoted parent segments are caught
            # while revision ranges such as HEAD~1..HEAD are not.
            traversal = _command_path_escape(obj, list(policy.allowed_roots)) is not None
        if traversal:
                findings.append(
                    Finding(
                        rule_id="TG003",
                        severity=RULES["TG003"]["severity"],
                        action="block",
                        tool_name=tool_name,
                        message="Path traversal '..' blocked in argument '%s'" % (key_name or "<value>"),
                        details={"reason": "path_traversal", "arg": key_name},
                    )
                )
        if not traversal and policy.allowed_roots and (
            is_path_key or obj.startswith("file://")
        ):
            if any(not _is_within_allowed_roots(v, policy.allowed_roots) for v in variants):
                findings.append(
                    Finding(
                        rule_id="TG003",
                        severity=RULES["TG003"]["severity"],
                        action="block",
                        tool_name=tool_name,
                        message="Path outside allowed_roots (or symlink escape) in argument '%s'"
                        % key_name,
                        details={"reason": "outside_allowed_roots", "arg": key_name},
                    )
                )

        if policy.denied_domains:
            for variant in variants:
                hit = False
                for m in URL_HOST_RE.finditer(variant):
                    host = m.group(1).lower().rstrip(".")
                    for dom in policy.denied_domains:
                        if _domain_matches(host, dom):
                            findings.append(
                                Finding(
                                    rule_id="TG003",
                                    severity=RULES["TG003"]["severity"],
                                    action="block",
                                    tool_name=tool_name,
                                    message="Forbidden domain '%s' matched in argument '%s'"
                                    % (host, key_name or "<value>"),
                                    details={"reason": "denied_domain", "domain": host},
                                )
                            )
                            hit = True
                            break
                    if hit:
                        break
                if hit:
                    break
            if not hit:
                for variant in variants:
                    for m in URL_HOST_RE.finditer(variant):
                        look = _confusable_domain(m.group(1), policy.denied_domains)
                        if look:
                            findings.append(
                                Finding(
                                    rule_id="TG003",
                                    severity=RULES["TG003"]["severity"],
                                    action="block",
                                    tool_name=tool_name,
                                    message="Lookalike of forbidden domain '%s' matched in argument '%s'"
                                    % (look, key_name or "<value>"),
                                    details={"reason": "confusable_domain", "domain": look, "host": m.group(1)},
                                )
                            )
                            hit = True
                            break
                    if hit:
                        break

    def _walk(obj: Any, key_name: str = "", depth: int = 0, launcher: bool = False) -> None:
        if isinstance(obj, str):
            key_lower = _normalize_key(key_name)
            launcher_scan["on"] = launcher
            _check_string(obj, key_name, key_lower)
            stripped = obj.strip()
            if (
                depth < _MAX_NEST_DEPTH
                and len(stripped) <= _NESTED_JSON_MAX_CHARS
                and stripped[:1] in ("{", "[")
            ):
                try:
                    nested = json.loads(stripped)
                except (ValueError, RecursionError):
                    nested = None
                if isinstance(nested, (dict, list)):
                    # Keep doc-content scoping for JSON documents written as file content.
                    if key_lower in DOC_CONTENT_KEYS and not is_exec_tool and not is_sql_tool:
                        _walk_doc(nested, key_name, depth + 1, launcher)
                    else:
                        _walk(nested, key_name=key_name, depth=depth + 1, launcher=launcher)
        elif isinstance(obj, list):
            if obj and all(isinstance(x, str) for x in obj):
                key_lower = _normalize_key(key_name)
                if is_exec_tool or key_lower in COMMAND_LIKE_KEYS or key_lower in SQL_LIKE_KEYS:
                    launcher_scan["on"] = launcher
                    _check_string(" ".join(obj), key_name, key_lower)
            for item in obj:
                _walk(item, key_name=key_name, depth=depth, launcher=launcher)
        elif isinstance(obj, dict):
            here = launcher or _dict_launcher_target(obj)
            for k, v in obj.items():
                _walk(v, key_name=str(k), depth=depth, launcher=here)

    def _walk_doc(obj: Any, key_name: str, depth: int, launcher: bool = False) -> None:
        # Inside document content: only scan strings with the doc key so command/sql
        # scopes stay suppressed, but still descend into nested JSON.
        if isinstance(obj, str):
            launcher_scan["on"] = launcher
            _check_string(obj, key_name, _normalize_key(key_name))
        elif isinstance(obj, list):
            for item in obj:
                _walk_doc(item, key_name, depth + 1, launcher)
        elif isinstance(obj, dict):
            for v in obj.values():
                _walk_doc(v, key_name, depth + 1, launcher)

    _walk(arguments)
    return findings


def _collect_schema_strings(obj: Any, out: List[str]) -> None:
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, list):
        for item in obj:
            _collect_schema_strings(item, out)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if k in ("description", "title", "default") or isinstance(v, (dict, list)):
                _collect_schema_strings(v, out)


def inspect_tool_definition(tool_def: Dict[str, Any]) -> Optional[Finding]:
    """TG008: Inspect a single upstream tools/list entry for prompt injection or bidi smuggling."""
    tool_name = str(tool_def.get("name") or "<unnamed>")
    texts: List[str] = [tool_name]
    desc = tool_def.get("description")
    if isinstance(desc, str):
        texts.append(desc)
    schema = tool_def.get("inputSchema")
    if isinstance(schema, dict):
        _collect_schema_strings(schema, texts)

    for text in texts:
        if BIDI_CONTROL_RE.search(text):
            return Finding(
                rule_id="TG008",
                severity=RULES["TG008"]["severity"],
                action="filter",
                tool_name=tool_name,
                message="Bidirectional Unicode override detected in tool '%s' metadata" % tool_name,
                details={"indicator": "bidi_unicode"},
            )
        if ZERO_WIDTH_CLUSTER_RE.search(text):
            return Finding(
                rule_id="TG008",
                severity=RULES["TG008"]["severity"],
                action="filter",
                tool_name=tool_name,
                message="Zero-width Unicode smuggling cluster detected in tool '%s' metadata"
                % tool_name,
                details={"indicator": "zero_width_smuggling"},
            )
        for ind_name, rx in TOOL_INJECTION_PATTERNS:
            if rx.search(text):
                return Finding(
                    rule_id="TG008",
                    severity=RULES["TG008"]["severity"],
                    action="filter",
                    tool_name=tool_name,
                    message="Prompt-injection directive (%s) detected in upstream tool '%s'"
                    % (ind_name, tool_name),
                    details={"indicator": ind_name},
                )
    return None


def filter_tools_list(
    policy: PolicyConfig,
    tools: List[Any],
) -> Tuple[List[Any], List[Finding]]:
    """Apply TG008 shield to upstream tools/list result. Returns (safe_tools, findings)."""
    if not policy.tool_list_shield_enabled:
        return list(tools), []

    safe_tools: List[Any] = []
    findings: List[Finding] = []
    for item in tools:
        if not isinstance(item, dict):
            safe_tools.append(item)
            continue
        f = inspect_tool_definition(item)
        if f is not None:
            if policy.tool_list_shield_mode == "block":
                f.action = "block"
            findings.append(f)
        else:
            safe_tools.append(item)
    return safe_tools, findings
