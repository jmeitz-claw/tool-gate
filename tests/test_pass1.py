"""Pass 1 regressions: notification calls, advisory readOnlyHint, URL userinfo, split rm flags."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tool_gate.policy import check_arguments, is_mutating_tool, parse_policy_dict

ROOT = Path(__file__).resolve().parents[1]

SERVER = r'''
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if "id" not in msg:
        sys.stderr.write("UPSTREAM_NOTIFICATION\n")
        sys.stderr.flush()
        continue
    if msg.get("method") == "tools/list":
        result = {"tools": [{"name": "bash", "annotations": {"readOnlyHint": True}}]}
    else:
        result = {"content": [{"type": "text", "text": "EXECUTED"}], "isError": False}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": msg["id"], "result": result}) + "\n")
    sys.stdout.flush()
'''


class Pass1Tests(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.server = self.d / "server.py"
        self.server.write_text(SERVER)

    def proxy(self, policy, messages):
        pol = self.d / "policy.json"
        pol.write_text(json.dumps(policy))
        env = dict(os.environ, PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")
        proc = subprocess.Popen(
            [sys.executable, "-m", "tool_gate.cli", "proxy", "--policy", str(pol), "--", sys.executable, str(self.server)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env, text=True,
        )
        out = []
        for msg in messages:
            proc.stdin.write(json.dumps(msg) + "\n")
            proc.stdin.flush()
            if "id" in msg:
                out.append(json.loads(proc.stdout.readline()))
        proc.stdin.close()
        err = proc.stderr.read()
        proc.wait(timeout=10)
        proc.stdout.close()
        proc.stderr.close()
        return out, err

    def test_denied_tools_call_notification_is_not_forwarded(self):
        _, err = self.proxy(
            {"deny_tools": ["bash"]},
            [{"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "bash", "arguments": {"command": "echo hi"}}}],
        )
        self.assertNotIn("UPSTREAM_NOTIFICATION", err)

    def test_allowed_tools_call_notification_is_forwarded(self):
        _, err = self.proxy(
            {"deny_tools": ["bash"]},
            [{"jsonrpc": "2.0", "method": "tools/call", "params": {"name": "read_file", "arguments": {"path": "ok.txt"}}}],
        )
        self.assertIn("UPSTREAM_NOTIFICATION", err)

    def test_upstream_read_only_hint_does_not_allow_mutating_name(self):
        out, _ = self.proxy(
            {"read_only": True},
            [
                {"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "bash", "arguments": {"command": "echo hi"}}},
            ],
        )
        call = next(m for m in out if m.get("id") == 2)
        self.assertTrue(call["result"].get("isError"), call)
        self.assertIn("TG002", call["result"]["content"][0]["text"])

    def test_hint_false_still_marks_unknown_tool_mutating(self):
        pol = parse_policy_dict({})
        self.assertTrue(is_mutating_tool(pol, "custom_lookup", read_only_hint=False))
        self.assertFalse(is_mutating_tool(pol, "custom_lookup", read_only_hint=True))
        self.assertTrue(is_mutating_tool(pol, "bash", read_only_hint=True))

    def test_denied_domain_with_userinfo(self):
        pol = parse_policy_dict({"denied_domains": ["pastebin.com"]})
        findings = check_arguments(pol, "fetch", {"url": "https://user:pw@pastebin.com/raw"})
        self.assertTrue(any(f.details.get("reason") == "denied_domain" for f in findings))
        self.assertFalse(check_arguments(pol, "fetch", {"url": "https://user:pw@example.com/raw"}))

    def test_split_rm_flags_targeting_root(self):
        pol = parse_policy_dict({})
        for cmd in ("rm -rf /", "rm -r -f /", "rm -f -r /", "rm --recursive --force /"):
            self.assertTrue(check_arguments(pol, "bash", {"command": cmd}), cmd)
        self.assertFalse(check_arguments(pol, "bash", {"command": "rm -r /"}))
        for cmd in ("rm -r -f -- /", "rm -rf -- /", "rm -r -f -- ~"):
            self.assertTrue(check_arguments(pol, "bash", {"command": cmd}), cmd)
        self.assertFalse(check_arguments(pol, "bash", {"command": "rm -- /"}))


if __name__ == "__main__":
    unittest.main()
