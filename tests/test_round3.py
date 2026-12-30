"""Round 3: pure builtins outside the root, bounded rate-limit timestamps."""
import unittest

from tool_gate.circuit_breaker import SessionState
from tool_gate.policy import check_arguments, parse_policy_dict


def reasons(pol, cmd):
    return [f.details.get("reason") for f in check_arguments(pol, "bash", {"command": cmd})]


class PureBuiltinTests(unittest.TestCase):
    def setUp(self):
        self.pol = parse_policy_dict({"allowed_roots": ["/srv/data"]})

    def test_pure_builtins_allowed_after_leaving_root(self):
        for cmd in ("cd .. && echo hi", "cd .. && printf x", "cd .. && true", "cd .. && false",
                    "cd .. && pwd", "cd .. && cd /srv/data && ls", "cd .. && /bin/echo hi"):
            self.assertEqual(reasons(self.pol, cmd), [], cmd)

    def test_filesystem_and_unknown_commands_blocked_after_leaving_root(self):
        for cmd in ("cd .. && ls", "cd .. && cat x", "cd .. && bash -c ls", "cd .. && unknowncmd",
                    "cd .. && python3 -c pass", "cd .. && touch x"):
            self.assertIn("path_traversal", reasons(self.pol, cmd), cmd)

    def test_returning_inside_root_restores_access(self):
        self.assertEqual(reasons(self.pol, "cd .. && cd /srv/data && cat a.txt"), [])


class BoundedTimestampTests(unittest.TestCase):
    def test_timestamps_not_kept_without_rate_limit(self):
        s = SessionState()
        for i in range(1000):
            s.commit_call_request("t", "h", 0, 0.0, now=float(i))
        self.assertEqual(len(s.call_timestamps), 0)

    def test_timestamps_bounded_by_window_and_limit_still_enforced(self):
        s = SessionState()
        blocked = 0
        for i in range(2000):
            now = float(i) * 0.1
            msg = s.check_rate_and_caps("t", max_calls_total=None, max_calls_per_tool={},
                                        default_max_calls_per_tool=None, rate_limit_window_sec=10,
                                        rate_limit_max_calls=5, now=now)
            if msg:
                blocked += 1
            else:
                s.commit_call_request("t", "h", 0, 0.0, now=now)
            self.assertLessEqual(len(s.call_timestamps), 5)
        self.assertGreater(blocked, 0)
        s2 = SessionState()
        allowed = 0
        for i in range(100):
            now = float(i)
            msg = s2.check_rate_and_caps("t", max_calls_total=None, max_calls_per_tool={},
                                         default_max_calls_per_tool=None, rate_limit_window_sec=10,
                                         rate_limit_max_calls=5, now=now)
            if not msg:
                allowed += 1
                s2.commit_call_request("t", "h", 0, 0.0, now=now)
        self.assertGreater(allowed, 5)
        self.assertLess(allowed, 100)
        self.assertLessEqual(len(s2.call_timestamps), 10)


if __name__ == "__main__":
    unittest.main()
