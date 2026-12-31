# Changelog

## v1.3.1 — 2026-12-30

Security fix release. Closes four ways around `denied_arg_patterns` rules with `scope: "command"` that EffectParity found while benchmarking ToolGate 1.3.0 on `hukkin/tomli`.

### Fixed
- **Shell quote splitting:** `'g''i''t' push`, `"g"it push`, `g\it push`, `'git' push` and `$'git' push` are now matched. ToolGate builds an unquoted form of the command (quotes and backslash escapes removed, `$'...'` decoded, including code inside `sh -c`, `eval`, `$(...)`, backticks and here-documents) and matches command-scope patterns against it as well as the original text. Whitespace that was quoted stays inside its word, so `echo "git push"` is not re-split.
- **Git global options before the subcommand:** `git -C . push`, `git -c x=y push`, `git --git-dir=... push`, `--work-tree`, `--no-pager`, `-P` and the other global options are removed in an extra candidate form, so `git -C . push` is seen as `git push`. Commands run through git configuration that executes shell code (`-c alias.x='!...'`, `core.pager`, `core.fsmonitor`, `core.sshCommand`, `diff.external`, and similar) are checked as candidate commands too.
- **Interpreter token splitting:** string literals inside list, tuple and array literals, and literals joined with `+`, are joined with spaces, so `python3 -c "subprocess.check_call(['git', 'push'])"` is seen as `git push`.
- **Script-edit launchers:** when a file write or edit targets a file that a later allowed command may execute (`.git/hooks/*`, `.husky/*`, `package.json`, `Makefile`, `conftest.py`, `test_*.py`, `*_test.py`, `*.sh`, `setup.py`, `tox.ini`, `pyproject.toml` and similar). CI workflow files are not included, because scanning them flagged a real agent write of a workflow containing `curl ... | sh`; workflow rules should use `scope: "any"`. For launcher paths, `scope: "command"` patterns are now also applied to the written content (`content`, `new_string`, `new_str`, and similar), including the normalized forms above. Writing `git push` into `README.md` or other documentation is still allowed.

Normalization only adds candidate strings. The original text is always matched, so no existing check is weakened.

### Added
- Policy option `"scan_launcher_content"` (default `true`). Set it to `false` to restore the 1.3.0 behavior for file writes. It can be overridden per agent profile.
- `tool_gate/cmdnorm.py`: the normalization layer.

### Performance
- Normalization scans at most the first 32,000 characters of a value and produces at most 64 candidate forms. Literal scanning is linear.
- Every normalization scan loop checks that each pass moves forward and stops otherwise, so malformed input cannot make normalization loop forever.

### Known limits
- A denied command assembled at runtime (for example `g=gi; t=t; $g$t push`, base64-decoded scripts, or a command read from a file that is not a recognized launcher path) is not reconstructed.
- Content written to a launcher path is checked even if that file is never executed, so a test file that merely contains the denied command text is blocked. Disable with `"scan_launcher_content": false` if that matters.
- Launcher detection is by path.
- Wrapper options that take a separate argument (`sudo -u me git ...`) leave the argument where the command word is expected, so git global options after such a wrapper are not stripped. A script written to an unrecognized path and later run explicitly is not treated as launcher content.

## v1.3.0 — 2026-12-30

### Changed
- **Lite edition.** From 1.3.0 the free release is ToolGate Lite: the live proxy with every runtime rule (`TG001`–`TG008`), including `allowed_roots`, traversal, denied-domain and confusable-domain checks, redaction, circuit breaker and tool-list shield; hash-chained audit log writing; `policy validate`; `init` (starter policy and MCP wrapper configs); and `demo`.
- **Moved to ToolGate Pro:** `replay-audit`, `audit-verify`, and PR-comment Markdown, SARIF and step-summary output. Pro command names print a one-line note with the Pro link and exit 2. `init` no longer writes `ci-templates/tool-gate.yml`.
- `demo` still runs the live proxy end to end and writes `report.json`; it no longer verifies the audit chain or writes PR-comment and SARIF artifacts.
- Version 1.2.0 remains available unchanged on PyPI and GitHub.

## v1.2.0 — 2026-12-30

Robustness review release. Behavior changed, so read the migration notes.

- **Policy bypasses fixed:** a `tools/call` sent without an id is now checked against policy instead of being forwarded as a notification. An upstream `readOnlyHint: true` no longer makes a mutating tool such as `bash` allowed in read-only mode. Denied-domain checks now see the host behind URL userinfo (`https://user@pastebin.com/x`), decimal/hex/octal/short IPv4 forms, IPv6 literals, IPv4-mapped IPv6, and ideographic dots. `rm` with separate or `--` flags (`rm -r -f /`, `rm -rf -- /`) is blocked.
- **Command paths:** shell commands are tokenized, honoring quotes, escapes, `$(...)`, backticks, percent-encoding, slash lookalikes, `$'...'`, Windows separators, and brace expansion. Glob segments such as `..?/` and `.*/` count as `..`. Variables assigned earlier in the same command are expanded.
- **Roots-aware `..`:** a bare `..` word is no longer blocked by itself. With `allowed_roots`, paths are resolved against a simulated working directory that follows `cd`, and a command is blocked only when it runs outside every root or names a path outside them. After a `cd` leaves the root, pure builtins (`echo`, `printf`, `true`, `false`, `pwd`, `cd`, `:`, `test`) are still allowed; anything else, including unknown commands, is blocked.
- **Confusable domains:** hosts are compared after IDNA/punycode decoding and a confusables skeleton. Lookalikes such as Cyrillic `pаstebin.com` are blocked with a distinct `confusable_domain` finding.
- **Strict policy booleans:** boolean policy fields accept JSON true/false and the strings true/false/yes/no. Other values, including 0/1, are rejected with an error naming the field.
- **Redaction:** plain assignments such as `token=`, `api_key=`, `access_token=`, and `secret=` are redacted.
- **Batches:** an allowed `tools/call` notification inside a JSON-RPC batch no longer leaves the batch waiting for a reply that never comes.
- **Memory:** rate-limit timestamps are kept only for the sliding window, so memory no longer grows with every call.
- **Tests and CI:** portable unittest suite and a GitHub Actions workflow for Python 3.9, 3.11, and 3.13.

### Migration notes

- **Strict booleans:** if a policy used `"read_only": "false"`, it previously became True because any non-empty string was truthy. Strings `"false"` and `"no"` are now False. Values such as `1`, `0`, `"on"`, or typos now fail policy validation instead of being coerced. Use JSON `true`/`false` or the strings `true`/`false`/`yes`/`no`.
- **`allowed_roots`:** command arguments are now checked against `allowed_roots`. Absolute paths outside the roots, and relative paths that resolve outside them after `cd`, are blocked in shell commands. Set `allowed_roots` to the workspace the agent should stay in. Without it, `cd ..` followed by a later relative read cannot be judged.

## v1.1.0 — 2026-12-28

Skeptical security/platform-engineer audit hardening release.

- **Proxy protocol fidelity:** replaced the synchronous request/response loop with a full-duplex event loop. Server-initiated requests (`roots/list`, sampling, elicitation) and client responses to them no longer deadlock; progress notifications emitted after a response are delivered immediately; legacy JSON-RPC batch arrays are handled element-wise.
- **Upstream stderr:** stderr is now drained and forwarded; previously a chatty upstream could fill the stderr pipe and deadlock the proxy. Forwarding is non-blocking so an unread parent stderr cannot stall traffic.
- **Shutdown:** client EOF closes upstream stdin even when requests are pending; `SIGTERM`/`SIGINT` stop the upstream cleanly and exit `0` (previously interpreter shutdown could abort with `_enter_buffered_busy`).
- **Blocked calls:** policy blocks on `tools/call` now return an MCP tool result with `isError: true` and the original `id` by default; `"block_response": "jsonrpc_error"` restores the legacy `-32001` JSON-RPC error.
- **TG003 bypasses fixed:** percent-encoded and double-encoded path traversal (`%2e%2e%2f`, `%252e...`, `..%5c`), encoded escapes from `allowed_roots`, plural/camelCase path keys (`paths`, `filePaths`), traversal in URL arguments, JSON-encoded string arguments, argv-style command lists (`["rm", "-rf", "/"]`), and `${IFS}` obfuscation.
- **TG007 coverage:** `Authorization: Basic` (validated by decoding `user:pass`), database connection URI passwords (`postgres://`, `postgresql://`, `mysql://`, `mongodb://`, `mongodb+srv://`, `redis://`, ...), GCP API keys, Slack webhooks, password/client-secret assignments, and secrets hidden in Base64 or percent-encoded text. Upstream JSON-RPC errors, notifications, and server-initiated requests are redacted too; echoed request-argument secrets are scrubbed from responses.
- **Observe mode:** `"mode": "observe"` (or `--mode observe`) audits would-be blocks, redactions, and filters as `decision: "observe"` without changing traffic, for shadow rollouts.
- **`tool-gate policy validate`:** checks schema, enums, regexes, and unknown/typo keys (`--strict`, `--agent-id`).
- **TG006:** added `circuit_breaker.exempt_tools` for legitimate identical-argument status polling; pagination with changing cursors was verified not to trip.
- **Audit durability:** logs created `0600` (existing wider modes tightened), `flock`-serialized append with tail re-read under lock only when another writer changed the file, for concurrent writers, shared-lock verification that tolerates an unfinished trailing line.
- Regression tests added for every item above (44 tests total).


## v1.0.0 — 2026-12-28

- Initial release of **ToolGate (`tool-gate` v1.0.0)** — pure Python 3.9+ stdlib namespaced package (`tool_gate`, zero top-level `cli.py` collision).
- Live stdio MCP JSON-RPC 2.0 proxy (`tool-gate proxy` / `tool-gate-proxy`) supporting both `Content-Length` (arbitrary header order, 16 MiB safety bound) and NDJSON framing.
- 8 runtime enforcement rules (`TG001`–`TG008`) including per-agent profile overrides, `readOnlyHint` + dry-run interception, scope-aware argument & symlink-escape firewall, call/rate/spend/token caps, identical & ping-pong loop circuit breaker, deterministic secret/PII redaction with Luhn check, and `tools/list` prompt-injection shield.
- Tamper-evident SHA-256 hash-chained JSONL audit log (`tool-gate audit-verify`) guaranteeing zero raw secrets in audit records.
- Offline trace simulator (`tool-gate replay-audit`), live subprocess demo (`tool-gate demo`), starter scaffolding (`tool-gate init`), idempotent injection-safe PR comment Markdown (`<!-- tool-gate-report -->`), and validated SARIF 2.1.0 output.
- Verified with 21/21 unit & adversarial hardening tests passing under `-W error` on Python 3.13.5 and 3.9.25 and benchmarked on real open-source MCP schemas and agent traces.
