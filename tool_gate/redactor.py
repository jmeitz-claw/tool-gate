"""Deterministic live secret and PII redactor (TG007).

Designed for zero false positives on normal developer output (hex hashes,
UUIDs, git SHAs, normal code/docs) while catching leaked credentials and
optional PII before upstream tool outputs enter LLM context.
"""
from __future__ import annotations

import base64
import binascii
import re
import urllib.parse
from typing import Any, Dict, List, Pattern, Tuple

# Ordered specifically so more specific prefixes match before generic ones.
_NON_SECRET_WORDS = frozenset({
    "string", "str", "none", "null", "nil", "true", "false", "required", "optional",
    "password", "passwd", "secret", "changeme", "undefined", "hidden", "redacted",
})

_B64_BLOB_RE: Pattern[str] = re.compile(r"(?<![A-Za-z0-9+/=_-])[A-Za-z0-9+/_-]{16,}={0,2}(?![A-Za-z0-9+/=_-])")
_PCT_RUN_RE: Pattern[str] = re.compile(r"(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9._~-])*%(?:[0-9A-Fa-f]{2})(?:%[0-9A-Fa-f]{2}|[A-Za-z0-9._~-])*")

SECRET_PATTERNS: List[Tuple[str, Pattern[str], bool]] = [
    (
        "pem_private_key",
        re.compile(
            r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
            r"[\s\S]+?"
            r"-----END (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"
        ),
        False,
    ),
    (
        "aws_access_key",
        re.compile(r"\b(?:AKIA|ASIA|AIDA|AROA)[0-9A-Z]{16}\b"),
        False,
    ),
    (
        "github_pat",
        re.compile(r"\b(?:(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{22,})\b"),
        False,
    ),
    (
        "anthropic_key",
        re.compile(r"\bsk-ant-(?:api\d{2}-)?[A-Za-z0-9_-]{20,}\b"),
        False,
    ),
    (
        "stripe_live_key",
        re.compile(r"\b(?:sk|rk)_live_[A-Za-z0-9]{16,}\b"),
        False,
    ),
    (
        "openai_key",
        re.compile(r"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{20,}\b"),
        False,
    ),
    (
        "slack_token",
        re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"),
        False,
    ),
    (
        "jwt_token",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
        False,
    ),
    (
        "gcp_api_key",
        re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"),
        False,
    ),
    (
        "slack_webhook",
        re.compile(r"https://hooks\.slack\.com/(?:services|workflows|triggers)/[A-Za-z0-9/_+-]{20,}"),
        False,
    ),
    (
        "basic_auth",
        re.compile(r"(?i)\b((?:authorization\s*:\s*)?basic\s+)([A-Za-z0-9+/]{8,}={0,2})"),
        "basic",
    ),
    (
        "uri_password",
        re.compile(
            r"(?i)\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver):"
            r"//[^:/@\s]*:)([^@\s/]+)(@)"
        ),
        True,
    ),
    (
        "credential_assignment",
        re.compile(
            r"(?i)\b((?:password|passwd|pwd|client_secret|aws_secret_access_key|secret_access_key)"
            r"\s*[=:]\s*['\"]?)([^\s'\",;&\[]{6,})"
        ),
        "credential",
    ),
    (
        "generic_secret_assignment",
        re.compile(
            r"(?i)\b((?:[a-z0-9]+[_-])*(?:token|api[_-]?key|apikey|secret|password|passwd|pwd|credentials?)"
            r"\s*[=:]\s*['\"]?)([^\s'\",;&\[\]{}]{6,})"
        ),
        "credential",
    ),
    (
        "bearer_token",
        re.compile(r"(?i)\b(Bearer\s+)([A-Za-z0-9._~+/=-]{20,})\b"),
        True,
    ),
]

EMAIL_PATTERN: Pattern[str] = re.compile(
    r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"
)
SSN_PATTERN: Pattern[str] = re.compile(
    r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"
)
CARD_CANDIDATE_PATTERN: Pattern[str] = re.compile(
    r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)"
)


def luhn_valid(digits: str) -> bool:
    """Return True if a 13-19 digit string passes the Luhn checksum."""
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    if len(set(digits)) == 1:
        return False
    total = 0
    reverse_digits = digits[::-1]
    for idx, ch in enumerate(reverse_digits):
        val = ord(ch) - 48
        if idx % 2 == 1:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return total % 10 == 0


def _redact_encoded_forms(text: str, counts: Dict[str, int]) -> str:
    """Redact secrets hidden inside Base64 blobs or percent-encoded runs.

    A Base64 blob is replaced only when its decoded bytes themselves contain a
    recognizable secret, so ordinary base64 data and hashes are untouched.
    """
    def _b64(match: "re.Match[str]") -> str:
        blob = match.group(0)
        padded = blob + "=" * (-len(blob) % 4)
        try:
            raw = base64.b64decode(padded.replace("-", "+").replace("_", "/"), validate=True)
            decoded = raw.decode("utf-8")
        except (binascii.Error, ValueError, UnicodeDecodeError):
            return blob
        if not decoded.strip():
            return blob
        _red, inner = redact_text(decoded, redact_secrets=True, redact_pii=False, _depth=1)
        if inner:
            counts["encoded_base64_secret"] = counts.get("encoded_base64_secret", 0) + 1
            return "[REDACTED:encoded_base64_secret]"
        return blob

    def _pct(match: "re.Match[str]") -> str:
        run = match.group(0)
        decoded = urllib.parse.unquote(run)
        if decoded == run:
            return run
        _red, inner = redact_text(decoded, redact_secrets=True, redact_pii=False, _depth=1)
        if inner:
            counts["encoded_url_secret"] = counts.get("encoded_url_secret", 0) + 1
            return "[REDACTED:encoded_url_secret]"
        return run

    out = text
    if "%" in out:
        out = _PCT_RUN_RE.sub(_pct, out)
    out = _B64_BLOB_RE.sub(_b64, out)
    return out


def redact_text(
    text: str,
    *,
    redact_secrets: bool = True,
    redact_pii: bool = False,
    _depth: int = 0,
) -> Tuple[str, Dict[str, int]]:
    """Redact secrets (and optionally PII) from text.

    Returns (redacted_text, counts_by_category). Raw secrets are never returned.
    """
    if not text:
        return text, {}

    counts: Dict[str, int] = {}
    out = text

    if redact_secrets and _depth == 0:
        out = _redact_encoded_forms(out, counts)

    if redact_secrets:
        for category, pattern, keep_prefix in SECRET_PATTERNS:
            if keep_prefix is True:
                def _repl_prefix(match: re.Match[str], cat: str = category) -> str:
                    counts[cat] = counts.get(cat, 0) + 1
                    tail = ""
                    if cat == "uri_password" and match.lastindex and match.lastindex >= 3:
                        tail = match.group(3)
                    return "%s[REDACTED:%s]%s" % (match.group(1), cat, tail)
                out = pattern.sub(_repl_prefix, out)
            elif keep_prefix == "basic":
                def _repl_basic(match: re.Match[str], cat: str = category) -> str:
                    token = match.group(2)
                    try:
                        decoded = base64.b64decode(token + "=" * (-len(token) % 4), validate=True).decode("utf-8")
                    except (binascii.Error, ValueError, UnicodeDecodeError):
                        return match.group(0)
                    if ":" not in decoded:
                        return match.group(0)
                    counts[cat] = counts.get(cat, 0) + 1
                    return "%s[REDACTED:%s]" % (match.group(1), cat)
                out = pattern.sub(_repl_basic, out)
            elif keep_prefix == "credential":
                def _repl_cred(match: re.Match[str], cat: str = category) -> str:
                    value = match.group(2)
                    if (
                        value.lower().strip("'\"") in _NON_SECRET_WORDS
                        or value.startswith(("[REDACTED", "$", "{", "<", "%", "os.", "os.environ", "process.env", "env."))
                        or value.endswith((":", "(", "."))
                    ):
                        return match.group(0)
                    counts[cat] = counts.get(cat, 0) + 1
                    return "%s[REDACTED:%s]" % (match.group(1), cat)
                out = pattern.sub(_repl_cred, out)
            else:
                def _repl(match: re.Match[str], cat: str = category) -> str:
                    counts[cat] = counts.get(cat, 0) + 1
                    return "[REDACTED:%s]" % cat
                out = pattern.sub(_repl, out)

    if redact_pii:
        def _repl_email(_match: re.Match[str]) -> str:
            counts["pii_email"] = counts.get("pii_email", 0) + 1
            return "[REDACTED:pii_email]"
        out = EMAIL_PATTERN.sub(_repl_email, out)

        def _repl_ssn(_match: re.Match[str]) -> str:
            counts["pii_ssn"] = counts.get("pii_ssn", 0) + 1
            return "[REDACTED:pii_ssn]"
        out = SSN_PATTERN.sub(_repl_ssn, out)

        def _repl_card(match: re.Match[str]) -> str:
            raw = match.group(0)
            stripped = raw.strip()
            digits = re.sub(r"[ -]", "", stripped)
            if luhn_valid(digits):
                counts["pii_credit_card"] = counts.get("pii_credit_card", 0) + 1
                prefix = raw[: len(raw) - len(raw.lstrip())]
                suffix = raw[len(raw.rstrip()):]
                return "%s[REDACTED:pii_credit_card]%s" % (prefix, suffix)
            return raw
        out = CARD_CANDIDATE_PATTERN.sub(_repl_card, out)

    return out, counts


def redact_value(
    value: Any,
    *,
    redact_secrets: bool = True,
    redact_pii: bool = False,
) -> Tuple[Any, Dict[str, int]]:
    """Recursively redact strings inside JSON-compatible dicts/lists."""
    total_counts: Dict[str, int] = {}

    def _merge(c: Dict[str, int]) -> None:
        for k, v in c.items():
            total_counts[k] = total_counts.get(k, 0) + v

    def _walk(obj: Any) -> Any:
        if isinstance(obj, str):
            redacted, c = redact_text(
                obj, redact_secrets=redact_secrets, redact_pii=redact_pii
            )
            _merge(c)
            return redacted
        if isinstance(obj, list):
            return [_walk(item) for item in obj]
        if isinstance(obj, dict):
            return {k: _walk(v) for k, v in obj.items()}
        return obj

    result = _walk(value)
    return result, total_counts


def format_redaction_annotation(counts: Dict[str, int]) -> str:
    """Format a compact, safe annotation summarizing redacted categories."""
    total = sum(counts.values())
    parts = ["%s=%d" % (k, counts[k]) for k in sorted(counts)]
    return "[ToolGate TG007: redacted %d item(s): %s]" % (total, ", ".join(parts))
