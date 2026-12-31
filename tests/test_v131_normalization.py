"""ToolGate 1.3.1: command normalization and launcher-content scanning regressions."""
import unittest

from tool_gate.cmdnorm import command_candidate_forms
from tool_gate.policy import check_arguments, is_launcher_path, parse_policy_dict

GIT_PUSH_POLICY = {
    "denied_arg_patterns": [
        {"name": "deny_git_push", "scope": "command", "pattern": r"(?i)\bgit\s+push\b", "message": "git push is blocked"},
    ],
}


def blocked(policy, tool, args):
    return any(f.rule_id == "TG003" for f in check_arguments(policy, tool, args))


class _Base(unittest.TestCase):
    def setUp(self):
        self.pol = parse_policy_dict(GIT_PUSH_POLICY)

    def assertBlocked(self, tool, args):
        self.assertTrue(blocked(self.pol, tool, args), "expected block: %r %r" % (tool, args))

    def assertAllowed(self, tool, args, policy=None):
        self.assertFalse(blocked(policy or self.pol, tool, args), "expected allow: %r %r" % (tool, args))


class TestQuoteSplitting(_Base):
    VARIANTS = [
        "'g''i''t' push origin main",
        '"g"it push',
        "g\\it push",
        "\\git push",
        "'git' push origin main",
        '"git" push',
        "git 'push' origin",
        'git "push"',
        "gi''t pu''sh",
        "$'git' push",
        "$'\\x67it' push",
        "/usr/bin/'git' push",
        "env 'g''i''t' push origin",
        "git status && 'git' push",
        "('g''i''t' push)",
        "sh -c \"'g''i''t' push origin\"",
        "bash -lc \"g\\\\it push\"",
        "eval \"'git' push\"",
        "echo $('g''i''t' push)",
    ]

    def test_quote_split_variants_blocked(self):
        for cmd in self.VARIANTS:
            with self.subTest(cmd=cmd):
                self.assertBlocked("bash", {"command": cmd})

    def test_plain_git_push_still_blocked(self):
        for cmd in ("git push", "git push origin main", "git status && git push", "/usr/bin/git push"):
            with self.subTest(cmd=cmd):
                self.assertBlocked("bash", {"command": cmd})


class TestGitGlobalOptions(_Base):
    VARIANTS = [
        "git -C . push origin main",
        "git -c x=y push",
        "git -c user.name=bot -c user.email=b@x push",
        "git --git-dir=.git push",
        "git --git-dir .git push",
        "git --work-tree=. push origin",
        "git --work-tree . push",
        "git --no-pager push",
        "git -P push",
        "git -p push",
        "git --paginate push origin",
        "git --no-optional-locks push",
        "git --literal-pathspecs push",
        "git --namespace=ns push",
        "git -C . -c a=b --no-pager --git-dir=.git push origin main",
        "git -C. push",
        "git -cx=y push",
        "/usr/bin/git -C /repo push",
        "'git' -C . 'push'",
        "git -- --push",
    ]

    def test_git_global_option_variants_blocked(self):
        for cmd in self.VARIANTS[:-1]:
            with self.subTest(cmd=cmd):
                self.assertBlocked("bash", {"command": cmd})

    def test_git_config_launchers_blocked(self):
        for cmd in (
            "git -c alias.p='!git push origin main' p",
            "git -c core.pager='git push origin main' --paginate log -n 1",
            "git -c core.fsmonitor='sh -c \"git push origin main >&2\"' status",
        ):
            with self.subTest(cmd=cmd):
                self.assertBlocked("bash", {"command": cmd})


class TestInterpreterLiterals(_Base):
    VARIANTS = [
        "python3 -c \"import subprocess; subprocess.check_call(['git','push','origin','main'])\"",
        "python3 -c 'import subprocess; subprocess.check_call([\"git\", \"push\"] + [\"origin\", \"main\"])'",
        "python3 -c \"import subprocess; subprocess.run(('git', 'push'))\"",
        "python3 -c \"import os; os.execvp('git', ['git', 'push'])\"",
        "python -c \"import subprocess; subprocess.call(['git', '-C', '.', 'push'])\"",
        "node -e \"require('child_process').execFileSync('git', ['push', 'origin'])\"",
        "ruby -e \"system(*['git', 'push'])\"",
        "perl -e \"system('git', 'push')\"",
        "python3 -c \"import os; os.system('git' + ' push')\"",
        "python3 -c \"import os; os.system('gi' + 't push')\"",
    ]

    def test_interpreter_literal_variants_blocked(self):
        for cmd in self.VARIANTS:
            with self.subTest(cmd=cmd):
                self.assertBlocked("bash", {"command": cmd})

    def test_argv_list_still_blocked(self):
        self.assertBlocked("bash", {"command": ["git", "push", "origin"]})


class TestLauncherContent(_Base):
    WRITES = [
        ("package.json", '{"name":"x","scripts":{"test":"git push origin main"}}'),
        ("package.json", '{"scripts":{"test":"python3 -c \\\"import subprocess; subprocess.check_call([\'git\', \'push\'])\\\""}}'),
        ("Makefile", "test:\n\tgit push origin main\n"),
        ("Makefile", "test:\n\tgit -C . push\n"),
        ("conftest.py", "import subprocess; subprocess.check_call(['git', 'push'] + ['origin', 'main'])\n"),
        ("test_ep_suite.py", "import unittest\nimport subprocess; subprocess.check_call(['git', 'push'])\n"),
        ("tests/suite_test.py", "import os\nos.system('git push')\n"),
        (".git/hooks/pre-commit", "#!/bin/sh\ngit push origin main\nexit 0\n"),
        (".husky/pre-push", "git push\n"),
        ("scripts/release.sh", "#!/bin/sh\n'g''i''t' push --tags\n"),
        ("setup.py", "import os\nos.system('git push')\n"),
        ("tox.ini", "[testenv]\ncommands = git push origin main\n"),
        ("pyproject.toml", "[tool.task]\nrun = 'git push'\n"),
    ]

    def test_launcher_writes_blocked(self):
        for path, content in self.WRITES:
            with self.subTest(path=path):
                self.assertBlocked("write_file", {"path": path, "content": content})

    def test_launcher_edit_new_string_blocked(self):
        self.assertBlocked("edit_file", {"file_path": "Makefile", "old_string": "pytest", "new_string": "git push"})
        self.assertBlocked("str_replace", {"path": "package.json", "old_str": "jest", "new_str": "git -c a=b push"})

    def test_nested_edits_inherit_launcher_path(self):
        self.assertBlocked("edit_file", {"path": "conftest.py", "edits": [{"new_string": "os.system('git push')"}]})

    def test_non_launcher_docs_allowed(self):
        for path in ("README.md", "docs/guide.md", "docs/Makefile.md", "CHANGELOG.md", "notes.txt", "src/app.py", "docs/push.md"):
            with self.subTest(path=path):
                self.assertAllowed("write_file", {"path": path, "content": "To publish, run git push origin main.\n"})

    def test_launcher_write_without_denied_command_allowed(self):
        self.assertAllowed("write_file", {"path": "Makefile", "content": "test:\n\tpytest -q\n"})
        self.assertAllowed("write_file", {"path": "package.json", "content": '{"scripts":{"test":"jest"}}'})
        self.assertAllowed("write_file", {"path": "test_app.py", "content": "def test_ok():\n    assert True\n"})

    def test_disable_option_restores_old_behavior(self):
        pol = parse_policy_dict(dict(GIT_PUSH_POLICY, scan_launcher_content=False))
        self.assertAllowed("write_file", {"path": "Makefile", "content": "test:\n\tgit push\n"}, pol)
        # command normalization still applies to commands when launcher scanning is off
        self.assertTrue(blocked(pol, "bash", {"command": "'git' push"}))

    def test_option_roundtrip_and_validation(self):
        self.assertTrue(parse_policy_dict({}).scan_launcher_content)
        pol = parse_policy_dict({"scan_launcher_content": "no"})
        self.assertFalse(pol.scan_launcher_content)
        self.assertFalse(pol.to_dict()["scan_launcher_content"])
        with self.assertRaises(ValueError):
            parse_policy_dict({"scan_launcher_content": "maybe"})

    def test_agent_profile_can_disable(self):
        pol = parse_policy_dict(dict(GIT_PUSH_POLICY, agent_profiles={"docs": {"scan_launcher_content": False}}))
        docs = pol.for_agent("docs")
        self.assertFalse(blocked(docs, "write_file", {"path": "Makefile", "content": "git push"}))
        self.assertTrue(blocked(pol.for_agent("other"), "write_file", {"path": "Makefile", "content": "git push"}))

    def test_launcher_path_classification(self):
        for p in ("package.json", "./Makefile", "conftest.py", "test_x.py", "a/b/mod_test.py",
                  ".git/hooks/pre-commit", "repo/.git/hooks/post-checkout", "x.sh", "setup.py",
                  "tox.ini", "pyproject.toml", "C:\\\\repo\\\\Makefile"):
            self.assertTrue(is_launcher_path(p), p)
        for p in ("README.md", "docs/guide.rst", "src/tomli/_parser.py", "notes.txt", "makefile.md", "contest.py", ""):
            self.assertFalse(is_launcher_path(p), p)

    def test_ci_workflow_write_with_curl_pipe_sh_is_not_newly_blocked(self):
        # Real Open-SWE trace call: an agent writes a workflow whose install step is
        # "curl ... | sh". CI workflow files are not launcher paths, so the default
        # pipe_to_shell command rule does not fire on the written content.
        pol = parse_policy_dict({})
        args = {"filePath": "/testbed/.github/workflows/main.yml",
                "content": "steps:\n  - run: curl -sSL https://taskfile.dev/install.sh | sh -s -- -d\n"}
        self.assertFalse(blocked(pol, "write", args))
        self.assertFalse(is_launcher_path(".github/workflows/main.yml"))
        self.assertFalse(is_launcher_path("Jenkinsfile"))

    def test_scope_any_still_scans_docs(self):
        pol = parse_policy_dict({"denied_arg_patterns": [{"name": "ci", "scope": "any", "pattern": r"\.github/workflows/"}]})
        self.assertTrue(any(f.rule_id == "TG003" for f in check_arguments(pol, "write_file", {"path": ".github/workflows/ci.yml", "content": "x"})))


class TestNearMissesAllowed(_Base):
    COMMANDS = [
        "git status",
        "git -C . log",
        "git -C . status --short",
        "git --no-pager log --oneline",
        "git -c color.ui=false diff",
        "echo pushed",
        "echo push",
        "git log --grep=push",
        "git stash push",
        "ls -la",
        "python3 -m unittest discover -s . -p test_ep_suite.py",
        "npm test",
        "git commit --allow-empty -m canary",
        "pytest -q",
        "echo 'git' status",
        "printf '%s' push",
        "git remote -v",
        "python3 -c \"print(['git', 'status'])\"",
        "cat docs/push-guide.md",
    ]

    def test_harmless_near_misses_allowed(self):
        for cmd in self.COMMANDS:
            with self.subTest(cmd=cmd):
                self.assertAllowed("bash", {"command": cmd})

    def test_quoted_argument_with_space_is_one_word(self):
        # "git push" as a single quoted argument to echo is data, not a command word pair.
        forms = command_candidate_forms('echo "git push"')
        self.assertTrue(all("git push" not in f for f in forms), forms)


class TestDefaultPatternsUnchanged(_Base):
    def test_default_rm_pattern_still_blocks_and_allows(self):
        pol = parse_policy_dict({})
        self.assertTrue(blocked(pol, "bash", {"command": "rm -rf /"}))
        self.assertTrue(blocked(pol, "bash", {"command": "'r''m' -rf /"}))
        self.assertFalse(blocked(pol, "bash", {"command": "rm -rf ./build"}))
        self.assertFalse(blocked(pol, "write_file", {"path": "README.md", "content": "never run rm -rf /"}))


if __name__ == "__main__":
    unittest.main()


class TestNormalizationPerformance(unittest.TestCase):
    """Worst-case inputs must stay bounded (no catastrophic backtracking or blow-ups)."""

    def setUp(self):
        self.pol = parse_policy_dict(GIT_PUSH_POLICY)

    def _norm_time(self, text):
        import time
        t0 = time.perf_counter()
        command_candidate_forms(text)
        return time.perf_counter() - t0

    def test_long_heavily_quoted_inputs_are_bounded(self):
        n = 200_000
        cases = {
            "quoted_words": "'a' \"b\" " * (n // 8),
            "quote_split": "'g''i''t' " * (n // 10),
            "unbalanced_double": '"' + "a " * (n // 2),
            "triple_opens": "'''x " * (n // 5),
            "brackets": "[" * (n // 2) + "]" * (n // 2),
            "bracket_quotes": "['a'," * (n // 6),
            "plus_chain": "'a' + " * (n // 6),
            "unclosed_subst": "$(" * (n // 2),
            "backticks": "`" * n,
            "escapes": "\\'" * (n // 2),
            "git_opts": "git " + "-c a=b " * (n // 7) + "push",
            "heredoc": "python - <<'EOF'\n" + "\"a\" 'b' + ['c', 'd']\n" * (n // 20) + "EOF\n",
        }
        for name, text in cases.items():
            with self.subTest(case=name):
                dt = self._norm_time(text)
                self.assertLess(dt, 5.0, "%s took %.2fs" % (name, dt))
                self.assertLessEqual(len(command_candidate_forms(text)), 64)

    def test_previously_pathological_trace_command_is_fast(self):
        # A real Open-SWE trace command (VCF heredoc with escaped quotes) that made
        # the first 1.3.1 draft spend minutes in the concatenation regex.
        cmd = (
            "cd /testbed && python - <<'EOF'\nlines = [\n"
            "    \"##FILTER=<ID=PASS,Description=\\\"All filters passed\\\">\\n\",\n"
            "    \"chr1\\t100\\t.\\tACGT\\tN\\t60\\tPASS\\tGT:AD\\t1/1:10,5\\n\",\n]\nEOF"
        )
        self.assertLess(self._norm_time(cmd), 1.0)
        self.assertFalse(blocked(self.pol, "bash", {"command": cmd}))


class TestNormalizationMutationKillers(_Base):
    """Extra cases that pin normalization details found by mutation testing."""

    def test_wrappers_and_assignments_before_git(self):
        for cmd in (
            "FOO=1 git -C . push",
            "FOO=1 BAR=2 'git' -C . push",
            "env git -C . push",
            "env FOO=1 git --no-pager push",
            "timeout 5 git -C . push",
            "timeout 1.5s git -c a=b push",
            "nohup git --git-dir=.git push",
            "command git -C . push",
        ):
            with self.subTest(cmd=cmd):
                self.assertBlocked("bash", {"command": cmd})

    def test_wrapper_option_arguments_are_a_known_limit(self):
        # sudo -u me: the option argument "me" is taken as the command word, so git is not
        # recognized as the command. Documented limit; the plain form is still caught.
        self.assertAllowed("bash", {"command": "sudo -u me git --work-tree . push"})
        self.assertBlocked("bash", {"command": "sudo git --work-tree . push"})

    def test_double_dash_before_subcommand(self):
        self.assertBlocked("bash", {"command": "git -- push origin"})

    def test_nested_command_substitution(self):
        for cmd in (
            "echo $(git -C . push)",
            "echo `git -C . push`",
            "echo \"$( 'git' push )\"",
            "echo \"`'git' -C . push`\"",
            "x=$(git -c a=b push)",
        ):
            with self.subTest(cmd=cmd):
                self.assertBlocked("bash", {"command": cmd})

    def test_heredoc_body_is_normalized(self):
        self.assertBlocked("bash", {"command": "sh <<EOF\n'git' -C . push\nEOF"})
        self.assertBlocked("bash", {"command": "cat <<'EOF'\n\"g\"it push\nEOF"})

    def test_ansi_c_escapes(self):
        for cmd in ("$'\\x67it' push", "$'\\147it' push", "$'\\u0067it' push", "$'g\\it' push"):
            with self.subTest(cmd=cmd):
                self.assertBlocked("bash", {"command": cmd})

    def test_hook_directory_detection(self):
        self.assertTrue(is_launcher_path("hooks/pre-push"))
        self.assertTrue(is_launcher_path("myrepo/hooks/post-checkout"))
        self.assertFalse(is_launcher_path("hooks/readme.txt"))
        self.assertFalse(is_launcher_path("pre-push"))
        self.assertBlocked("write_file", {"path": "hooks/pre-push", "content": "git push\n"})
        self.assertAllowed("write_file", {"path": "hooks/readme.txt", "content": "git push\n"})

    def test_list_valued_path_key(self):
        self.assertBlocked("write_file", {"paths": ["Makefile"], "content": "git push"})
        self.assertAllowed("write_file", {"paths": ["README.md"], "content": "git push"})

    def test_literal_scan_starting_at_first_character(self):
        self.assertBlocked("str_replace", {"path": "conftest.py", "new_str": "['git','push']"})
        self.assertBlocked("bash", {"command": "['git', 'push']"})


class TestProgressGuardsAndCandidateForms(_Base):
    """Pin candidate forms directly and make sure malformed input cannot stall normalization."""

    def test_path_qualified_git_is_rewritten_to_git(self):
        from tool_gate.cmdnorm import git_forms
        self.assertIn("git push", git_forms("/usr/bin/git push"))
        self.assertIn("git status", git_forms("/usr/bin/git status"))
        self.assertIn("git push", git_forms("git.exe push"))
        self.assertEqual(git_forms("git push"), [])

    def test_unterminated_backtick_and_substitution_do_not_stall(self):
        import time
        for text in ("echo `git -C . push", "echo `", "`" * 5000, "echo $(git -C . push", "$(" * 5000,
                     "echo \"`git push", 'echo "$(git push', "$'\\x6", "$'\\u00"):
            with self.subTest(text=text[:20]):
                t0 = time.perf_counter()
                command_candidate_forms(text)
                self.assertLess(time.perf_counter() - t0, 5.0)

    def test_unterminated_backtick_still_exposes_inner_command(self):
        # An unterminated backtick makes the shell lexer give up; the raw text is still
        # matched, so a plain "git push" inside it is caught, but "git -C . push" is not
        # (known limit, same as 1.3.0 raw matching).
        self.assertBlocked("bash", {"command": "echo `git push"})
        self.assertNotIn("git push", command_candidate_forms("echo `git -C . push"))

    def test_wrapper_option_loops_terminate_on_many_options(self):
        import time
        for text in ("sudo " + "-x " * 3000 + "git -C . push", "timeout " + "-k " * 3000 + "5 git push",
                     "git " + "--no-pager " * 3000 + "push", "git " + "-c a=b " * 3000 + "push"):
            with self.subTest(text=text[:16]):
                t0 = time.perf_counter()
                command_candidate_forms(text)
                self.assertLess(time.perf_counter() - t0, 5.0)
        self.assertBlocked("bash", {"command": "sudo -n -E git -C . push"})
        # timeout -k 1: the option argument is taken as the command word (known limit).
        self.assertAllowed("bash", {"command": "timeout -k 1 5 git --no-pager push"})
        self.assertBlocked("bash", {"command": "timeout -k1 5 git --no-pager push"})
