"""Lite-edition tests: core CLI still works, Pro-only commands are refused, demo runs."""
import importlib.util
import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr, redirect_stdout
from pathlib import Path

import tool_gate
from tool_gate.cli import main as cli_main

PRO_URL = "https://meitzcraft7.gumroad.com/l/dgshdi"


def run(argv):
    out, err = io.StringIO(), io.StringIO()
    with redirect_stdout(out), redirect_stderr(err):
        try:
            code = cli_main(argv)
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


class TestLiteEdition(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)

    def tearDown(self):
        self._tmp.cleanup()

    def test_version_is_1_3_0(self):
        self.assertEqual(tool_gate.__version__, "1.3.0")

    def test_init_writes_policy_and_mcp_configs_but_no_ci_template(self):
        code, _, err = run(["init", "--dir", str(self.root)])
        self.assertEqual(code, 0, err)
        files = sorted(str(x.relative_to(self.root)) for x in self.root.rglob("*") if x.is_file())
        self.assertIn("tool-gate.json", files)
        self.assertFalse(any(f.startswith("ci-templates") for f in files), files)
        code, _, err = run(["policy", "validate", "--policy", str(self.root / "tool-gate.json")])
        self.assertEqual(code, 0, err)

    def test_pro_commands_are_refused_with_link(self):
        for argv in (["replay-audit", "--policy", "tool-gate.json", "--trace", "t"],
                     ["audit-verify", "--log", "a.jsonl"]):
            code, _, err = run(argv)
            self.assertEqual(code, 2, argv)
            self.assertIn("ToolGate Pro", err)
            self.assertIn(PRO_URL, err)

    def test_demo_runs_and_writes_only_json_report(self):
        d = self.root / "demo"
        code, _, err = run(["demo", "--out-dir", str(d)])
        self.assertEqual(code, 0, err)
        files = sorted(str(x.relative_to(d)) for x in d.rglob("*") if x.is_file())
        self.assertIn("report.json", files)
        self.assertFalse(any(f.endswith((".sarif", ".md")) for f in files), files)
        json.loads((d / "report.json").read_text(encoding="utf-8"))

    def test_paid_modules_are_absent(self):
        self.assertIsNone(importlib.util.find_spec("tool_gate.reports"))
        import tool_gate.audit as audit
        self.assertFalse(hasattr(audit, "verify_audit_log"))

    def test_help_lists_only_lite_commands(self):
        code, out, _ = run(["--help"])
        self.assertEqual(code, 0)
        self.assertNotIn("replay-audit", out)
        self.assertNotIn("audit-verify", out)


if __name__ == "__main__":
    unittest.main()
