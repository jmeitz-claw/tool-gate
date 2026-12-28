"""PR comment Markdown and SARIF 2.1.0 report generators for ToolGate."""
from __future__ import annotations

import re
from typing import Any, Dict, List

from tool_gate import RULES, __version__

PR_COMMENT_MARKER = "<!-- tool-gate-report -->"
_BT = chr(96)

_CONTROL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _sanitize_md(text: str) -> str:
    """Prevent Markdown table breakage and HTML comment injection."""
    s = _CONTROL_RE.sub("", str(text))
    s = s.replace("<!--", "&lt;!--").replace("-->", "--&gt;")
    s = s.replace("\r\n", " ").replace("\n", " ").replace("\r", " ")
    s = s.replace("|", "\\|")
    s = s.replace(_BT, "'")
    return s.strip()


def _code(val: str) -> str:
    return _BT + val + _BT


def _sarif_level(severity: str) -> str:
    sev = severity.lower()
    if sev in ("critical", "high"):
        return "error"
    if sev == "medium":
        return "warning"
    return "note"


def render_pr_comment(report: Dict[str, Any]) -> str:
    """Render an idempotent, injection-safe GitHub PR comment Markdown report."""
    summary = report.get("summary") or {}
    findings = report.get("findings") or []
    passed = bool(report.get("passed", len(findings) == 0))
    status_badge = "PASS" if passed else "BLOCKED / FINDINGS"

    lines: List[str] = [
        PR_COMMENT_MARKER,
        "## ToolGate Runtime Firewall Report — %s" % _code(status_badge),
        "",
        "| Metric | Value |",
        "| --- | --- |",
        "| ToolGate Version | %s |" % _code(_sanitize_md(str(report.get("version", __version__)))),
        "| Agent Profile | %s |" % _code(_sanitize_md(str(report.get("agent_id", "default")))),
        "| Total Calls Inspected | %s |" % _code(str(int(summary.get("total_calls", 0)))),
        "| Allowed | %s |" % _code(str(int(summary.get("allow", 0)))),
        "| Blocked | %s |" % _code(str(int(summary.get("block", 0)))),
        "| Redacted (TG007) | %s |" % _code(str(int(summary.get("redact", 0)))),
        "| Dry-Run Intercepted | %s |" % _code(str(int(summary.get("dry_run", 0)))),
        "| Filtered Tools (TG008) | %s |" % _code(str(int(summary.get("filter", 0)))),
        "| Estimated Tokens | %s |" % _code(str(int(summary.get("total_tokens", 0)))),
        "| Estimated Spend (USD) | %s |" % _code("$%.4f" % float(summary.get("total_spend_usd", 0.0))),
    ]

    if report.get("audit_verified") is not None:
        lines.append(
            "| Hash-Chained Audit Log | %s |"
            % _code("VERIFIED" if report["audit_verified"] else "TAMPERED")
        )

    lines.append("")
    if not findings:
        lines.append("No runtime policy violations or secret leaks detected.")
    else:
        lines.append("### Findings (%d)" % len(findings))
        lines.append("")
        lines.append("| Rule | Severity | Action | Tool | Message |")
        lines.append("| --- | --- | --- | --- | --- |")
        for f in findings[:100]:
            lines.append(
                "| %s | %s | %s | %s | %s |"
                % (
                    _code(_sanitize_md(str(f.get("rule_id", "")))),
                    _code(_sanitize_md(str(f.get("severity", "")))),
                    _code(_sanitize_md(str(f.get("action", "")))),
                    _code(_sanitize_md(str(f.get("tool_name", "")))),
                    _sanitize_md(str(f.get("message", ""))),
                )
            )
        if len(findings) > 100:
            lines.append("")
            lines.append("_...and %d more finding(s) truncated._" % (len(findings) - 100))

    lines.append("")
    return "\n".join(lines)


def to_sarif(report: Dict[str, Any], artifact_uri: str = "tool-gate-session.jsonl") -> Dict[str, Any]:
    """Convert a ToolGate report dict into a valid SARIF 2.1.0 document."""
    rules_list: List[Dict[str, Any]] = []
    for rid in sorted(RULES.keys()):
        meta = RULES[rid]
        rules_list.append({
            "id": meta["id"],
            "name": meta["name"],
            "shortDescription": {"text": meta["shortDescription"]},
            "defaultConfiguration": {"level": _sarif_level(meta["severity"])},
        })

    results: List[Dict[str, Any]] = []
    for idx, f in enumerate(report.get("findings") or [], start=1):
        rid = str(f.get("rule_id") or "TG001")
        sev = str(f.get("severity") or RULES.get(rid, {}).get("severity", "high"))
        tool_name = str(f.get("tool_name") or "<unknown>")
        msg = str(f.get("message") or "ToolGate policy finding")
        results.append({
            "ruleId": rid,
            "level": _sarif_level(sev),
            "message": {"text": "[%s] %s" % (tool_name, msg)},
            "locations": [
                {
                    "physicalLocation": {
                        "artifactLocation": {"uri": artifact_uri},
                        "region": {"startLine": idx},
                    }
                }
            ],
            "properties": {
                "action": f.get("action", "block"),
                "tool_name": tool_name,
            },
        })

    return {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "ToolGate",
                        "version": str(report.get("version", __version__)),
                        "informationUri": "https://github.com/jmeitz-claw/tool-gate",
                        "rules": rules_list,
                    }
                },
                "results": results,
            }
        ],
    }


def validate_sarif(sarif: Dict[str, Any]) -> List[str]:
    """Lightweight structural validator for SARIF 2.1.0 compliance."""
    errors: List[str] = []
    if not isinstance(sarif, dict):
        return ["SARIF root must be an object"]
    if sarif.get("version") != "2.1.0":
        errors.append("SARIF version must be '2.1.0'")
    runs = sarif.get("runs")
    if not isinstance(runs, list) or not runs:
        errors.append("SARIF runs must be a non-empty list")
        return errors
    for r_idx, run in enumerate(runs):
        if not isinstance(run, dict):
            errors.append("runs[%d] must be an object" % r_idx)
            continue
        driver = (run.get("tool") or {}).get("driver")
        if not isinstance(driver, dict) or not driver.get("name"):
            errors.append("runs[%d].tool.driver.name is required" % r_idx)
            continue
        rule_ids = {
            rule.get("id") for rule in (driver.get("rules") or []) if isinstance(rule, dict)
        }
        results = run.get("results")
        if not isinstance(results, list):
            errors.append("runs[%d].results must be a list" % r_idx)
            continue
        for idx, res in enumerate(results):
            if not isinstance(res, dict):
                errors.append("runs[%d].results[%d] must be an object" % (r_idx, idx))
                continue
            rid = res.get("ruleId")
            if rid not in rule_ids:
                errors.append("runs[%d].results[%d].ruleId '%r' not declared in driver.rules" % (r_idx, idx, rid))
            if res.get("level") not in ("error", "warning", "note", "none"):
                errors.append("runs[%d].results[%d].level invalid" % (r_idx, idx))
            if not isinstance((res.get("message") or {}).get("text"), str):
                errors.append("runs[%d].results[%d].message.text required" % (r_idx, idx))
    return errors
