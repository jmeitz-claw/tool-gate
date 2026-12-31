"""Command-line interface for ToolGate (tool-gate & tool-gate-proxy)."""
from __future__ import annotations

import argparse
import json
import os
import sys
from typing import Any, Dict, List, Optional, Sequence

from tool_gate import __version__
from tool_gate.demo import run_demo
from tool_gate.policy import PolicyConfig, load_policy, parse_policy_dict
from tool_gate.proxy import ToolGateProxy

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




KNOWN_POLICY_KEYS = frozenset({
    "version", "mode", "block_response", "default_action", "read_only", "dry_run",
    "allow_tools", "deny_tools", "mutating_tool_patterns", "allowed_roots",
    "block_path_traversal", "denied_arg_patterns", "denied_domains", "scan_launcher_content",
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




def _cmd_init(args: argparse.Namespace) -> int:
    base = os.path.abspath(args.dir)
    os.makedirs(base, exist_ok=True)
    targets = [
        (os.path.join(base, "tool-gate.json"), json.dumps(_starter_policy_dict(), indent=2, sort_keys=True) + "\n"),
        (os.path.join(base, "mcp-configs", "cursor.mcp.json"), json.dumps(_starter_cursor_mcp(), indent=2) + "\n"),
        (os.path.join(base, "mcp-configs", "claude-code.mcp.json"), json.dumps(_starter_claude_mcp(), indent=2) + "\n"),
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

    p_pol = sub.add_parser("policy", help="Policy utilities")
    pol_sub = p_pol.add_subparsers(dest="policy_command")
    p_val = pol_sub.add_parser("validate", help="Validate a tool-gate.json policy file")
    p_val.add_argument("--policy", required=True, help="Path to tool-gate.json policy file")
    p_val.add_argument("--agent-id", default=None, help="Validate the effective policy for this agent profile")
    p_val.add_argument("--strict", action="store_true", help="Treat unknown-key warnings as failures")

    p_init = sub.add_parser("init", help="Scaffold tool-gate.json and MCP wrapper configs")
    p_init.add_argument("--dir", default=".", help="Target directory")
    p_init.add_argument("--force", action="store_true", help="Overwrite existing files")

    p_demo = sub.add_parser("demo", help="Run live end-to-end stdio proxy demo with mock upstream MCP server")
    p_demo.add_argument("--out-dir", default=None, help="Directory for demo artifacts")

    return parser


LITE_PRO_COMMANDS = ("replay-audit", "audit-verify")
LITE_PRO_URL = "https://meitzcraft7.gumroad.com/l/dgshdi"


def _lite_pro_refusal(argv):
    """Lite: paid commands are names only; explain and exit 2."""
    args = list(sys.argv[1:] if argv is None else argv)
    if args and args[0] in LITE_PRO_COMMANDS:
        sys.stderr.write("tool-gate: '%s' is part of ToolGate Pro: %s\n" % (args[0], LITE_PRO_URL))
        return 2
    return None


def main(argv: Optional[Sequence[str]] = None) -> int:
    refusal = _lite_pro_refusal(argv)
    if refusal is not None:
        return refusal
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.command:
        parser.print_help(sys.stderr)
        return EXIT_ERROR
    if args.command == "proxy":
        return _cmd_proxy(args)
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
