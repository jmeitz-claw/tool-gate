"""Command-line interface for ToolGate (tool-gate & tool-gate-proxy)."""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Optional, Sequence

from tool_gate import __version__
from tool_gate.audit import verify_audit_log
from tool_gate.demo import run_demo
from tool_gate.policy import PolicyConfig, load_policy, parse_policy_dict
from tool_gate.proxy import ToolGateProxy, load_trace_events, replay_events
from tool_gate.reports import render_pr_comment, to_sarif, validate_sarif

EXIT_OK = 0
EXIT_VIOLATION = 1
EXIT_ERROR = 2


def _write_json(path: str, obj: Any) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(obj, fh, indent=2, sort_keys=True, ensure_ascii=False)
        fh.write("\n")


def _write_text(path: str, text: str) -> None:
    parent = os.path.dirname(os.path.abspath(path))
    if parent:
        os.makedirs(parent, exist_ok=True)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(text)


def _starter_policy_dict() -> Dict[str, Any]:
    pol = PolicyConfig(
        default_action="allow",
        read_only=False,
        dry_run=False,
        allow_tools=[],
        deny_tools=["delete_*", "drop_*", "destroy_*"],
        allowed_roots=["."],
        denied_domains=["pastebin.com", "ngrok.io"],
        max_calls_total=200,
        max_calls_per_tool={"bash": 60, "shell": 60},
        max_spend_usd=5.0,
        max_tokens=250000,
        max_identical_consecutive=3,
        max_ping_pong_cycles=2,
        redaction_enabled=True,
        redact_pii=False,
        tool_list_shield_enabled=True,
        tool_list_shield_mode="filter",
        agent_profiles={
            "reviewer": {
                "read_only": True,
                "max_calls_total": 50,
                "max_spend_usd": 1.0,
            }
        },
    )
    return pol.to_dict()


def _starter_cursor_mcp() -> Dict[str, Any]:
    return {
        "mcpServers": {
            "filesystem-guarded": {
                "command": "tool-gate-proxy",
                "args": [
                    "--policy",
                    "tool-gate.json",
                    "--agent-id",
                    "cursor",
                    "--audit-log",
                    ".tool-gate/audit.jsonl",
                    "--",
                    "npx",
                    "-y",
                    "@modelcontextprotocol/server-filesystem",
                    ".",
                ],
            }
        }
    }


def _starter_claude_mcp() -> Dict[str, Any]:
    return {
        "mcpServers": {
            "filesystem-guarded": {
                "command": "tool-gate-proxy",
                "args": [
                    "--policy",
                    "tool-gate.json",
                    "--agent-id",
                    "claude-code",
                    "--audit-log",
                    ".tool-gate/audit.jsonl",
                    "--",
                    "npx",
                    "-y",
                    "@modelcontextprotocol/server-filesystem",
                    ".",
                ],
            }
        }
    }


STARTER_CI_YAML = """name: ToolGate Policy & Audit Gate

on:
  pull_request:
    branches: [main, master]
  push:
    branches: [main, master]

permissions:
  contents: read
  security-events: write

jobs:
  tool-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4

      - uses: actions/setup-python@v5
        with:
          python-version: "3.11"

      - name: Install ToolGate
        run: pip install tool-gate-cli

      - name: Replay Recorded Agent Traces Through ToolGate
        if: $__DOLLAR_OPEN__ hashFiles('traces/*.jsonl', 'traces/*.json') != '' }}
        run: |
          tool-gate replay-audit \\
            --policy tool-gate.json \\
            --trace traces \\
            --audit-log .tool-gate/ci-audit.jsonl \\
            --out-json .tool-gate/report.json \\
            --out-md .tool-gate/pr-comment.md \\
            --out-sarif .tool-gate/tool-gate.sarif \\
            --write-step-summary

      - name: Verify Hash-Chained Audit Log Integrity
        if: $__DOLLAR_OPEN__ hashFiles('.tool-gate/*.jsonl') != '' }}
        run: tool-gate audit-verify --log .tool-gate/ci-audit.jsonl

      - name: Upload SARIF to GitHub Code Scanning
        if: $__DOLLAR_OPEN__ always() && hashFiles('.tool-gate/tool-gate.sarif') != '' && (github.event_name != 'pull_request' || github.event.pull_request.head.repo.full_name == github.repository) }}
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: .tool-gate/tool-gate.sarif
""".replace("$__DOLLAR_OPEN__", "$" + "{{")


def _cmd_proxy(args: argparse.Namespace) -> int:
    upstream_cmd = list(args.upstream or [])
    if upstream_cmd and upstream_cmd[0] == "--":
        upstream_cmd = upstream_cmd[1:]
    if not upstream_cmd:
        sys.stderr.write("error: proxy requires an upstream command after '--'\n")
        return EXIT_ERROR

    try:
        policy = load_policy(args.policy) if args.policy else PolicyConfig()
    except (FileNotFoundError, ValueError) as exc:
        sys.stderr.write("error: %s\n" % exc)
        return EXIT_ERROR

    if args.read_only:
        policy.read_only = True
    if args.dry_run:
        policy.dry_run = True
    if args.mode:
        policy.mode = args.mode

    proxy = ToolGateProxy(
        upstream_cmd,
        policy,
        agent_id=args.agent_id,
        audit_log_path=args.audit_log,
        framing=args.framing,
        upstream_framing=args.upstream_framing,
    )
    return proxy.run()


def _cmd_replay_audit(args: argparse.Namespace) -> int:
    try:
        policy = load_policy(args.policy)
        events = load_trace_events(args.trace)
    except (FileNotFoundError, ValueError) as exc:
        sys.stderr.write("error: %s\n" % exc)
        return EXIT_ERROR

    if args.read_only:
        policy.read_only = True
    if args.dry_run:
        policy.dry_run = True
    if args.mode:
        policy.mode = args.mode

    report = replay_events(
        policy,
        events,
        agent_id=args.agent_id,
        audit_log_path=args.audit_log,
    )
    if args.audit_log:
        ver = verify_audit_log(args.audit_log)
        report["audit_verified"] = bool(ver["valid"])

    if args.out_json:
        _write_json(args.out_json, report)
    if args.out_md or args.write_step_summary:
        md = render_pr_comment(report)
        if args.out_md:
            _write_text(args.out_md, md)
        if args.write_step_summary:
            summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
            if summary_path:
                with open(summary_path, "a", encoding="utf-8") as fh:
                    fh.write(md + "\n")
    if args.out_sarif:
        sarif = to_sarif(report, artifact_uri=os.path.basename(args.trace))
        errs = validate_sarif(sarif)
        if errs:
            sys.stderr.write("error: generated SARIF failed validation: %s\n" % errs)
            return EXIT_ERROR
        _write_json(args.out_sarif, sarif)

    sys.stdout.write(json.dumps(report["summary"], sort_keys=True) + "\n")
    return EXIT_OK if report["passed"] else EXIT_VIOLATION


KNOWN_POLICY_KEYS = frozenset({
    "version", "mode", "block_response", "default_action", "read_only", "dry_run",
    "allow_tools", "deny_tools", "mutating_tool_patterns", "allowed_roots",
    "block_path_traversal", "denied_arg_patterns", "denied_domains",
    "max_calls_total", "max_calls_per_tool", "default_max_calls_per_tool",
    "rate_limit_window_sec", "rate_limit_max_calls", "max_spend_usd", "max_tokens",
    "tool_costs_usd", "default_tool_cost_usd", "usd_per_1k_tokens",
    "circuit_breaker", "redaction", "tool_list_shield", "agent_profiles",
})


def _cmd_policy_validate(args: argparse.Namespace) -> int:
    """Validate a policy file (schema, enums, regexes, unknown keys) without running anything."""
    errors: List[str] = []
    warnings: List[str] = []
    raw: Any = None
    try:
        if not os.path.exists(args.policy):
            raise FileNotFoundError("Policy file not found: %s" % args.policy)
        with open(args.policy, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        policy = parse_policy_dict(raw)
        if args.agent_id:
            policy = policy.for_agent(args.agent_id)
    except (FileNotFoundError, ValueError) as exc:
        errors.append(str(exc))
        policy = None
    if isinstance(raw, dict):
        for key in sorted(set(raw) - KNOWN_POLICY_KEYS):
            warnings.append("unknown policy key '%s' (ignored)" % key)
        profiles = raw.get("agent_profiles")
        if isinstance(profiles, dict):
            for pid, prof in profiles.items():
                if isinstance(prof, dict):
                    for key in sorted(set(prof) - KNOWN_POLICY_KEYS):
                        warnings.append("unknown key '%s' in agent_profiles[%s] (ignored)" % (key, pid))
            if args.agent_id and args.agent_id not in profiles:
                warnings.append("agent id '%s' has no profile; base policy applies" % args.agent_id)
    result: Dict[str, Any] = {
        "policy": args.policy,
        "valid": not errors and policy is not None,
        "errors": errors,
        "warnings": warnings,
    }
    if policy is not None:
        result["effective"] = {
            "mode": policy.mode,
            "block_response": policy.block_response,
            "default_action": policy.default_action,
            "read_only": policy.read_only,
            "dry_run": policy.dry_run,
            "agent_id": args.agent_id or "default",
        }
    if args.strict and warnings:
        result["valid"] = False
    sys.stdout.write(json.dumps(result, indent=2, sort_keys=True) + "\n")
    if errors:
        return EXIT_ERROR
    return EXIT_OK if result["valid"] else EXIT_VIOLATION


def _cmd_audit_verify(args: argparse.Namespace) -> int:
    try:
        res = verify_audit_log(args.log)
    except (FileNotFoundError, ValueError) as exc:
        sys.stderr.write("error: %s\n" % exc)
        return EXIT_ERROR

    if args.out_json:
        _write_json(args.out_json, res)
    sys.stdout.write(json.dumps(res, sort_keys=True) + "\n")
    return EXIT_OK if res["valid"] else EXIT_VIOLATION


def _cmd_init(args: argparse.Namespace) -> int:
    base = os.path.abspath(args.dir)
    os.makedirs(base, exist_ok=True)
    targets = [
        (os.path.join(base, "tool-gate.json"), json.dumps(_starter_policy_dict(), indent=2, sort_keys=True) + "\n"),
        (os.path.join(base, "mcp-configs", "cursor.mcp.json"), json.dumps(_starter_cursor_mcp(), indent=2) + "\n"),
        (os.path.join(base, "mcp-configs", "claude-code.mcp.json"), json.dumps(_starter_claude_mcp(), indent=2) + "\n"),
        (os.path.join(base, "ci-templates", "tool-gate.yml"), STARTER_CI_YAML),
    ]
    written: List[str] = []
    skipped: List[str] = []
    for path, content in targets:
        if os.path.exists(path) and not args.force:
            skipped.append(path)
            continue
        _write_text(path, content)
        written.append(path)
    sys.stdout.write(json.dumps({"written": written, "skipped": skipped}, indent=2) + "\n")
    return EXIT_OK


def _cmd_demo(args: argparse.Namespace) -> int:
    try:
        report = run_demo(out_dir=args.out_dir)
    except Exception as exc:
        sys.stderr.write("error: demo failed: %s\n" % exc)
        return EXIT_ERROR
    sys.stdout.write(
        json.dumps(
            {
                "summary": report["summary"],
                "demo_checks": report["demo_checks"],
                "artifacts": report["artifacts"],
            },
            indent=2,
            sort_keys=True,
        )
        + "\n"
    )
    return EXIT_OK


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="tool-gate",
        description="ToolGate: Live Runtime MCP Proxy & Spend/Secret Firewall",
    )
    parser.add_argument("--version", action="version", version="tool-gate %s" % __version__)
    sub = parser.add_subparsers(dest="command")

    p_proxy = sub.add_parser("proxy", help="Run live stdio MCP proxy in front of an upstream MCP server")
    p_proxy.add_argument("--policy", default=None, help="Path to tool-gate.json policy file")
    p_proxy.add_argument("--agent-id", default="default", help="Agent profile id for per-agent overrides")
    p_proxy.add_argument("--audit-log", default=None, help="Path to hash-chained JSONL audit log")
    p_proxy.add_argument("--read-only", action="store_true", help="Force read-only mode (TG002)")
    p_proxy.add_argument("--dry-run", action="store_true", help="Intercept mutating tools in dry-run mode (TG002)")
    p_proxy.add_argument("--mode", choices=("enforce", "observe"), default=None, help="Override policy mode: enforce (default) or observe (shadow/audit-only)")
    p_proxy.add_argument("--framing", choices=("auto", "content-length", "ndjson"), default="auto")
    p_proxy.add_argument("--upstream-framing", choices=("auto", "content-length", "ndjson"), default="auto")
    p_proxy.add_argument("upstream", nargs=argparse.REMAINDER, help="Upstream MCP server command after '--'")

    p_rep = sub.add_parser("replay-audit", help="Simulate ToolGate policy over recorded agent traces")
    p_rep.add_argument("--policy", required=True, help="Path to tool-gate.json policy file")
    p_rep.add_argument("--trace", required=True, help="Path to trace .jsonl, .json, or directory")
    p_rep.add_argument("--agent-id", default="default", help="Agent profile id")
    p_rep.add_argument("--audit-log", default=None, help="Optional hash-chained JSONL audit log output")
    p_rep.add_argument("--read-only", action="store_true")
    p_rep.add_argument("--dry-run", action="store_true")
    p_rep.add_argument("--mode", choices=("enforce", "observe"), default=None, help="Override policy mode")
    p_rep.add_argument("--out-json", default=None)
    p_rep.add_argument("--out-md", default=None)
    p_rep.add_argument("--out-sarif", default=None)
    p_rep.add_argument("--write-step-summary", action="store_true")

    p_ver = sub.add_parser("audit-verify", help="Verify hash-chain integrity of a ToolGate audit log")
    p_ver.add_argument("--log", required=True, help="Path to JSONL audit log")
    p_ver.add_argument("--out-json", default=None)

    p_pol = sub.add_parser("policy", help="Policy utilities")
    pol_sub = p_pol.add_subparsers(dest="policy_command")
    p_val = pol_sub.add_parser("validate", help="Validate a tool-gate.json policy file")
    p_val.add_argument("--policy", required=True, help="Path to tool-gate.json policy file")
    p_val.add_argument("--agent-id", default=None, help="Validate the effective policy for this agent profile")
    p_val.add_argument("--strict", action="store_true", help="Treat unknown-key warnings as failures")

    p_init = sub.add_parser("init", help="Scaffold tool-gate.json, MCP wrapper configs, and CI workflow")
    p_init.add_argument("--dir", default=".", help="Target directory")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing files")

    p_demo = sub.add_parser("demo", help="Run live end-to-end stdio proxy demo with mock upstream MCP server")
    p_demo.add_argument("--out-dir", default=None, help="Directory for demo artifacts")

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help(sys.stderr)
        return EXIT_ERROR
    if args.command == "proxy":
        return _cmd_proxy(args)
    if args.command == "replay-audit":
        return _cmd_replay_audit(args)
    if args.command == "audit-verify":
        return _cmd_audit_verify(args)
    if args.command == "init":
        return _cmd_init(args)
    if args.command == "demo":
        return _cmd_demo(args)
    if args.command == "policy":
        if args.policy_command == "validate":
            return _cmd_policy_validate(args)
        sys.stderr.write("error: policy requires a subcommand: validate\n")
        return EXIT_ERROR
    return EXIT_ERROR


def main_proxy(argv: Optional[Sequence[str]] = None) -> int:
    """Direct entrypoint for tool-gate-proxy console script."""
    raw = list(sys.argv[1:] if argv is None else argv)
    if raw and raw[0] == "--version":
        return main(["--version"])
    return main(["proxy"] + raw)


if __name__ == "__main__":
    sys.exit(main())
