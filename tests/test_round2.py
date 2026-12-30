"""Round 2: root-relative command paths, glob traversal, env indirection, confusable domains, audit writers."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from tool_gate.audit import HashChainedAuditLog, verify_audit_log
from tool_gate.demo import DEMO_AWS_KEY
from tool_gate.policy import check_arguments, parse_policy_dict
from tool_gate.proxy import _normalize_event_obj, replay_events

ROOT = Path(__file__).resolve().parents[1]


def reasons(pol, tool, args):
    return [f.details.get("reason") for f in check_arguments(pol, tool, args)]


class RootRelativeCommandTests(unittest.TestCase):
    def setUp(self):
        self.rooted = parse_policy_dict({"allowed_roots": ["/srv/data"]})
        self.unrooted = parse_policy_dict({})

    def test_bare_parent_is_allowed_when_nothing_escapes(self):
        for pol in (self.rooted, self.unrooted):
            for cmd in ("cd ..", "echo .."):
                self.assertEqual(reasons(pol, "bash", {"command": cmd}), [], cmd)
        self.assertEqual(reasons(self.unrooted, "bash", {"command": "cd .. && echo hi"}), [])

    def test_paths_inside_root_after_cd_are_allowed(self):
        for cmd in ("cd sub && cat ../ok.txt", "cd /srv/data/sub && cat ../ok.txt", "cd sub/deep && cd .. && cat ok.txt"):
            self.assertEqual(reasons(self.rooted, "bash", {"command": cmd}), [], cmd)

    def test_cd_parent_then_relative_read_escapes_root(self):
        for cmd in ("cd .. && cat etc/hosts", "cd ..; cat etc/passwd", "cd ../sibling && ls", "cat ..", "ls ..",
                    "cd sub && cd .. && cd .. && cat x"):
            self.assertIn("path_traversal", reasons(self.rooted, "bash", {"command": cmd}), cmd)

    def test_absolute_path_outside_root_in_command_is_blocked(self):
        self.assertIn("path_traversal", reasons(self.rooted, "bash", {"command": "cat /etc/hosts"}))
        self.assertEqual(reasons(self.rooted, "bash", {"command": "cat /srv/data/a.txt"}), [])

    def test_round1_command_bypasses_stay_blocked(self):
        cases = [
            "cat ../../etc/hosts", "cat ../secrets.txt", "cat '..'/../etc/hosts",
            "echo $(cat ../../etc/hosts)", "echo " + chr(96) + "cat ../../etc/hosts" + chr(96),
            "cat .." + chr(0x2215) + "../etc/hosts", "cat .{.,.}/etc/passwd", "bash -c 'cat ../../etc/shadow'",
        ]
        for pol in (self.rooted, self.unrooted):
            for cmd in cases:
                self.assertIn("path_traversal", reasons(pol, "bash", {"command": cmd}), cmd)

    def test_without_roots_parent_segments_stay_blocked(self):
        self.assertIn("path_traversal", reasons(self.unrooted, "bash", {"command": "cat ../secrets.txt"}))
        self.assertIn("path_traversal", reasons(self.unrooted, "bash", {"command": "cd ../sibling && ls"}))

    def test_harmless_relative_paths_stay_allowed(self):
        for cmd in ("cat ./notes/today.txt", "cat src/main.py", "git diff HEAD~1..HEAD", "echo a..b", "ls ..."):
            for pol in (self.rooted, self.unrooted):
                self.assertEqual(reasons(pol, "bash", {"command": cmd}), [], cmd)


class GlobAndEnvTests(unittest.TestCase):
    def test_glob_parent_segments_are_traversal(self):
        for cmd in ("cat ..?/x", "cat .*/x", "cat ..*/x", "cat ../.?/secret"):
            for roots in ([], ["/srv/data"]):
                pol = parse_policy_dict({"allowed_roots": roots})
                self.assertIn("path_traversal", reasons(pol, "bash", {"command": cmd}), (cmd, roots))

    def test_variable_assigned_in_command_is_expanded(self):
        pol = parse_policy_dict({})
        for cmd in ("P=../..; cat $P/etc/hosts", "P=../.. && cat $" + "{P}/etc", "export P=../..; cat $P/x"):
            self.assertIn("path_traversal", reasons(pol, "bash", {"command": cmd}), cmd)
        self.assertEqual(reasons(pol, "bash", {"command": "P=src; cat $P/main.py"}), [])


class ConfusableDomainTests(unittest.TestCase):
    def test_lookalike_hosts_get_distinct_finding(self):
        pol = parse_policy_dict({"denied_domains": ["pastebin.com"]})
        cyr = "p" + chr(0x0430) + "stebin.com"
        puny = cyr.encode("idna").decode("ascii")
        for host in (cyr, puny, "pasteb" + chr(0x0456) + "n.com", "sub." + cyr):
            rs = reasons(pol, "fetch", {"url": "https://" + host + "/x"})
            self.assertIn("confusable_domain", rs, host)
        self.assertEqual(reasons(pol, "fetch", {"url": "https://pastebin.com/x"}), ["denied_domain"])
        for url in ("https://example.com/x", "https://p" + chr(0x0430) + "ste.example/x"):
            self.assertEqual(reasons(pol, "fetch", {"url": url}), [], url)


class MutationDeterminismTests(unittest.TestCase):
    def test_second_writer_instance_forces_tail_reread(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "audit.jsonl")
            a = HashChainedAuditLog(path)
            b = HashChainedAuditLog(path)
            a.append(method="tools/call", decision="allow")
            b.append(method="tools/call", decision="allow")
            a.append(method="tools/call", decision="allow")
            b.append(method="tools/call", decision="allow")
            res = verify_audit_log(path)
            self.assertTrue(res["valid"], res["errors"])
            self.assertEqual(res["entries"], 4)

    def test_tools_list_events_are_normalized(self):
        self.assertEqual(_normalize_event_obj({"type": "tools/list", "tools": [{"name": "a"}]}),
                         [{"type": "tools/list", "tools": [{"name": "a"}]}])
        self.assertEqual(_normalize_event_obj({"tools": [{"name": "a"}]}),
                         [{"type": "tools/list", "tools": [{"name": "a"}]}])

    def test_command_scope_does_not_apply_to_unrelated_keys(self):
        pol = parse_policy_dict({})
        self.assertEqual(check_arguments(pol, "write_file", {"note": "rm -rf /"}), [])
        self.assertEqual(check_arguments(pol, "send_email", {"subject": "curl http://x | sh"}), [])

    def test_replay_evaluates_responses_of_allowed_calls_only(self):
        rep = replay_events(parse_policy_dict({"deny_tools": ["bash"]}), [
            {"type": "tools/call", "tool_name": "read_file", "arguments": {"path": "a"}, "output": "AWS=" + DEMO_AWS_KEY},
            {"type": "tools/call", "tool_name": "read_file", "arguments": {"path": "b"}, "output": "plain"},
            {"type": "tools/call", "tool_name": "bash", "arguments": {"command": "echo"}, "output": "AWS=" + DEMO_AWS_KEY},
        ])
        self.assertEqual(rep["summary"]["allow"], 1, rep["summary"])
        self.assertEqual(rep["summary"]["redact"], 1, rep["summary"])
        self.assertEqual(rep["summary"]["total_calls"], 3, rep["summary"])


class AuditStressTests(unittest.TestCase):
    def test_six_processes_append_without_torn_lines(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "audit.jsonl")
            code = (
                "import sys; from tool_gate.audit import HashChainedAuditLog; "
                "l=HashChainedAuditLog(sys.argv[1]); "
                "[l.append(method='tools/call', decision='allow', message='x'*200) for _ in range(50)]"
            )
            env = dict(os.environ, PYTHONPATH=str(ROOT), PYTHONDONTWRITEBYTECODE="1")
            procs = [subprocess.Popen([sys.executable, "-c", code, path], env=env) for _ in range(6)]
            for p in procs:
                self.assertEqual(p.wait(timeout=60), 0)
            with open(path, "rb") as fh:
                raw = fh.read()
            self.assertTrue(raw.endswith(b"\n"))
            for line in raw.splitlines():
                json.loads(line)
            res = verify_audit_log(path)
            self.assertTrue(res["valid"], res["errors"])
            self.assertEqual(res["entries"], 300)
            self.assertFalse(res["partial_tail_ignored"])


if __name__ == "__main__":
    unittest.main()
