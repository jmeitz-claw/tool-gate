"""ToolGate: Live Runtime MCP Proxy & Spend/Secret Firewall."""
from __future__ import annotations

from typing import Dict

__version__ = "1.3.0"

RULES: Dict[str, Dict[str, str]] = {
    "TG001": {
        "id": "TG001",
        "name": "ToolNotAllowed",
        "severity": "high",
        "shortDescription": "Tool call denied by allowlist or explicit denylist",
    },
    "TG002": {
        "id": "TG002",
        "name": "ReadOnlyMutationBlocked",
        "severity": "high",
        "shortDescription": "Mutating tool blocked in read-only or dry-run mode",
    },
    "TG003": {
        "id": "TG003",
        "name": "DangerousArgumentBlocked",
        "severity": "critical",
        "shortDescription": "Tool arguments matched a denied shell/SQL/path-traversal/domain rule",
    },
    "TG004": {
        "id": "TG004",
        "name": "CallCapExceeded",
        "severity": "high",
        "shortDescription": "Per-session, per-tool, or rate-window call cap exceeded",
    },
    "TG005": {
        "id": "TG005",
        "name": "BudgetCapExceeded",
        "severity": "high",
        "shortDescription": "Hard USD spend or estimated token budget cap exceeded",
    },
    "TG006": {
        "id": "TG006",
        "name": "RetryLoopCircuitTripped",
        "severity": "high",
        "shortDescription": "Live retry-loop or ping-pong cycle circuit breaker tripped",
    },
    "TG007": {
        "id": "TG007",
        "name": "SecretOrPIIRedacted",
        "severity": "medium",
        "shortDescription": "Sensitive secret or PII detected and redacted in tool output",
    },
    "TG008": {
        "id": "TG008",
        "name": "ToolListInjectionBlocked",
        "severity": "critical",
        "shortDescription": "Prompt-injection or rug-pull directive detected in upstream tools/list",
    },
}

__all__ = ["__version__", "RULES"]
