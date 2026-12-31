# ToolGate (tool-gate)

PyPI package name: **tool-gate-cli** (`pip install tool-gate-cli`). The installed command remains `tool-gate`.

**ToolGate sits between your AI agent and its tools to block actions you disallow, enforce spending limits, and hide secrets in tool output.**

**ToolGate Lite** is the free edition, available here and on PyPI under the MIT License. **[ToolGate Pro](https://meitzcraft7.gumroad.com/l/dgshdi)** adds offline `replay-audit` on recorded traces, `audit-verify` for the hash-chained audit log, and CI reports (PR-comment Markdown, SARIF, step summaries, CI template). ToolGate Pro is pay-what-you-want, starting at $9 (suggested $19), one-time.

Also available as the **[Agent Safety Bundle](https://meitzcraft7.gumroad.com/l/cqzwpx)**: ContextShield, ToolGate, and MCPLock together for $29, one-time ($37 if bought separately).

Python 3.9 or newer. Uses only the Python standard library.

## Lite and Pro

| Feature | Lite (free, this repository) | Pro ([Gumroad](https://meitzcraft7.gumroad.com/l/dgshdi)) |
| --- | --- | --- |
| Live stdio MCP proxy (`proxy`, `tool-gate-proxy`) with every runtime rule `TG001`–`TG008` | Yes | Yes |
| Allow/deny lists, read-only and dry-run, `enforce` and `observe` modes, per-agent profiles | Yes | Yes |
| Path traversal and `allowed_roots` checks, denied domains including confusable and IDN lookalikes | Yes | Yes |
| Secret/PII redaction, circuit breaker, spend and token caps, `tools/list` shield | Yes | Yes |
| Hash-chained JSONL audit log writing | Yes | Yes |
| `policy validate`, `init` (starter policy and MCP wrapper configs), `demo` | Yes | Yes |
| `replay-audit`: simulate a policy over recorded traces | Pro | Yes |
| `audit-verify`: check audit log hash-chain integrity | Pro | Yes |
| PR-comment Markdown, SARIF 2.1.0, GitHub step summary, CI template | Pro | Yes |

If you run a Pro-only command, Lite prints a one-line note with the Pro link and exits with code 2. Lite writes the same audit log format as Pro, so logs written by Lite can be checked later with Pro's `audit-verify`.

## Quick start

Run these commands in any folder. Requires Python 3.9 or newer.

```bash
pip install tool-gate-cli
tool-gate demo --out-dir .tool-gate/demo
```

Runs a local demo through the proxy and writes a report and audit log under .tool-gate/demo.

![ToolGate terminal demo](assets/tool-gate-terminal-demo.gif)

## Install from GitHub

Alternatively, install from source:

```bash
git clone https://github.com/jmeitz-claw/tool-gate.git
cd tool-gate
pip install --no-deps .
```

You can also run `pip install --no-deps .` in the extracted Gumroad download.

## Benchmark at a glance

Replayed 4,979 real tool calls from 120 nvidia/Open-SWE-Traces v2.0 trajectories with 0 false positives. Added a median 0.256 ms overhead over 200 live proxy calls. On a separate labeled suite of 36 runtime cases, all 36 matched the expected result. See [BENCHMARK_OSS.md](BENCHMARK_OSS.md).

## How ToolGate works

ToolGate sits directly in front of any upstream stdio MCP server (Cursor, Claude Code, Codex, local agents) to enforce runtime allowlists, read-only/dry-run modes, dangerous-argument blocks, hard call & USD/token caps, live retry-loop circuit breakers, live secret/PII redaction on tool outputs *before* they enter LLM context, upstream `tools/list` prompt-injection filtering, and tamper-evident SHA-256 hash-chained audit logs.

## Set up ToolGate for your MCP server

Run `tool-gate init` in your project directory. It writes a starter policy and editor configurations. The default policy allows calls unless a rule blocks them, so set an allowlist for your agents before relying on it.

```bash
# 1. Scaffold starter policy and Cursor/Claude Code MCP configs
tool-gate init

# 2. Wrap any upstream stdio MCP server live
tool-gate proxy --policy tool-gate.json --agent-id cursor --audit-log .tool-gate/audit.jsonl -- \
  npx -y @modelcontextprotocol/server-filesystem .

# 3. Preview policy impact offline on recorded traces, and verify the audit hash chain: ToolGate Pro

# 4. Validate a policy before rollout (schema, enums, regexes, unknown/typo keys)
tool-gate policy validate --policy tool-gate.json --agent-id cursor
tool-gate policy validate --policy tool-gate.json --strict   # unknown keys fail

# 5. Shadow rollout: evaluate and audit every rule, but never block, redact, or filter
tool-gate proxy --policy tool-gate.json --mode observe --audit-log .tool-gate/audit.jsonl -- \
  npx -y @modelcontextprotocol/server-filesystem .
```

## Safe Rollout: `enforce` vs `observe`

- `"mode": "enforce"` (default): rules block, redact, and filter as documented.
- `"mode": "observe"`: shadow / audit-only. Every would-be block, dry-run interception, redaction, and `tools/list` filter is recorded in the hash-chained audit log with `"decision": "observe"` and a message prefixed `observe: would ...`, but traffic is forwarded unchanged. Use it to measure policy impact on production agents, then switch to `enforce`. Override per run with `--mode observe|enforce`.

## Blocked Call Responses

By default (`"block_response": "tool_error"`) a policy-blocked `tools/call` returns a valid MCP tool result with the original request `id` and `"isError": true`, so agent hosts deliver the denial to the model as a tool error rather than a transport failure. Set `"block_response": "jsonrpc_error"` to keep the legacy JSON-RPC error (code `-32001`).

## Proxy Protocol Fidelity

- Full-duplex forwarding: server-initiated requests (`roots/list`, `sampling/createMessage`, `elicitation/create`), client responses to them, cancellations, and progress notifications are relayed immediately, including notifications emitted after a response.
- Legacy JSON-RPC batch arrays are processed element-wise and answered as a batch.
- Upstream stderr is drained and forwarded to the proxy's stderr without ever blocking the MCP stream (excess is dropped if the parent stops reading stderr).
- Client EOF closes upstream stdin so the upstream can exit even with pending requests; `SIGTERM`/`SIGINT` shut the upstream down and exit `0`.
- Secrets in relayed upstream errors, notifications, and server requests are redacted, and echoed request arguments are redacted in responses. Audit records store only `args_sha256`, never raw arguments.

## Audit Log Durability

Audit logs are created `0600`; existing logs with group/other bits are tightened to `0600`. Appends take an exclusive `flock`, re-read the tail under the lock, write one complete line with `O_APPEND`, so concurrent ToolGate processes sharing one log keep one valid chain. Checking the chain with `audit-verify` is part of ToolGate Pro.

## Circuit Breaker and Polling

`TG006` keys on `(tool name, canonical arguments hash)`, so pagination or polling with changing `cursor`/`page` arguments never trips it, while identical retries and `A -> B -> A -> B` loops with identical arguments do. For status polling that legitimately repeats identical arguments, list the tool in `"circuit_breaker": {"exempt_tools": ["get_job_status"]}`.

## Runtime Rules (`TG001`–`TG008`)

| Rule | Severity | Enforcement |
| --- | --- | --- |
| `TG001` | `high` | Tool allowlist / explicit denylist with per-agent profile overrides (`--agent-id`) |
| `TG002` | `high` | Read-only & dry-run interception using upstream `readOnlyHint` + mutating verb patterns |
| `TG003` | `critical` | Scope-aware argument firewall: destructive shell (`rm -rf /`, `curl ... \| sh`), SQL `DROP/TRUNCATE`, path traversal (`../`, including percent-encoded `%2e%2e%2f`, double-encoded, plural `paths`, and JSON-encoded string arguments; argv lists and `${IFS}` command obfuscation), symlink escapes outside `allowed_roots`, and denied URL domains |
| `TG004` | `high` | Hard per-session, per-tool, and sliding rate-window call caps |
| `TG005` | `high` | Hard USD spend (per-tool cost table + token estimator) and token budget caps |
| `TG006` | `high` | Live circuit breaker tripping on consecutive identical retries or `A -> B -> A -> B` ping-pong cycles |
| `TG007` | `medium` | Live secret & optional PII redaction on upstream outputs (AWS, GitHub PAT, OpenAI, Anthropic, Stripe, Slack, PEM, JWT, Bearer, `Authorization: Basic`, database URI passwords (`postgres://`, `mongodb+srv://`, `redis://`, ...), GCP API keys, Slack webhooks, password assignments, and Base64/percent-encoded secrets; optional email/SSN/Luhn-verified credit cards) with zero raw secrets ever written to audit logs |
| `TG008` | `critical` | Upstream `tools/list` rug-pull & prompt-injection shield (filters/blocks `ignore previous instructions`, `<system>`, bidi Unicode overrides `U+202E`, exfiltration directives) |

## Exit Codes

- `0`: Clean / verified
- `1`: Policy violation or audit log tamper detected
- `2`: CLI, config, or malformed input error

## Benchmarks

See [`BENCHMARK_OSS.md`](BENCHMARK_OSS.md) for recorded benchmarks against 7 official `modelcontextprotocol/servers` v2.10.0 schemas, 120 real `nvidia/Open-SWE-Traces` v2.0 trajectories (4,979 calls), live subprocess stdio proxy latency, and the 36-case labeled threat suite.

## Related tools

| Tool | What it does |
| --- | --- |
| [ContextShield](https://github.com/jmeitz-claw/context-shield) | Remove hidden instructions and secrets from text before an agent reads it. [Store page](https://meitzcraft7.gumroad.com/l/ykcrdj). |
| [MCPLock](https://github.com/jmeitz-claw/mcp-lock) | Detect changed or suspicious tools used by AI agents. [Store page](https://meitzcraft7.gumroad.com/l/mjtrsw). |
| [LoopLedger](https://github.com/jmeitz-claw/loop-ledger) | Find repeated work and wasted tokens in agent runs. [Store page](https://meitzcraft7.gumroad.com/l/kjlksu). |

<details>
<summary>More tools from the same developer</summary>

- [Local-First Hypothesis Swarm](https://github.com/jmeitz-claw/hypothesis-swarm-obsidian): Research ideas locally and save ranked evidence for Obsidian. [Store page](https://meitzcraft7.gumroad.com/l/zsbrgn).
- [Agent CI Suite v2](https://github.com/jmeitz-claw/agent-ci): Run MCP tool, replay, and loop checks together on each pull request. [Store page](https://meitzcraft7.gumroad.com/l/fbftpk).
- [EvalDiff](https://github.com/jmeitz-claw/eval-diff): Compare agent behavior before and after a model or prompt change. [Store page](https://meitzcraft7.gumroad.com/l/sazloi).
- [PerfBisect](https://github.com/jmeitz-claw/perf-bisect): Find the commit that made code slower. [Store page](https://meitzcraft7.gumroad.com/l/twbzdv).
- [TraceReplay](https://github.com/jmeitz-claw/trace-replay): Replay recorded agent runs offline and compare behavior. [Store page](https://meitzcraft7.gumroad.com/l/pqxldu).
- [MergeLease](https://github.com/jmeitz-claw/merge-lease): Coordinate parallel coding agents across Git worktrees. [Store page](https://meitzcraft7.gumroad.com/l/kzzui).
- [SpliceLab](https://github.com/jmeitz-claw/splice-lab): Merge model weights, layers, and LoRA adapters offline. [Store page](https://meitzcraft7.gumroad.com/l/sxjmqq).

</details>

## License

MIT License. You may use, modify, and redistribute ToolGate under the MIT terms in [LICENSE](LICENSE).


## Path and Domain Checks (round 2 notes)

- Command paths: a bare `..` word is no longer blocked on its own. With `allowed_roots`, ToolGate simulates the working directory, starting at the first allowed root and following `cd`. It blocks only when a later command runs outside every root or names a path that resolves outside them. So `cd ..` and `echo ..` are allowed, while `cd .. && cat etc/hosts` is blocked. `cd sub && cat ../ok.txt` stays allowed because it resolves back inside the root. Without `allowed_roots`, any `..` segment other than a bare `..` word is blocked, and `cd ..` followed by a later relative read cannot be judged, so configure `allowed_roots`.
- Glob traversal: path segments such as `..?/`, `.*/`, and `..*/` are treated as `..`.
- Environment-variable indirection: variables assigned earlier in the same command are substituted before checking, so `P=../..; cat $P/etc` is blocked. Limit: a variable that comes from the surrounding environment, and is not assigned in the command, cannot be resolved by ToolGate.
- Denied domains: hosts are also compared after IDNA/punycode decoding and a confusables skeleton, so lookalikes such as Cyrillic `pаstebin.com` are blocked with a distinct `confusable_domain` finding. Policy booleans accept JSON true/false and the strings true/false/yes/no, and reject other values.

## Migrating to 1.2.0

- **Strict booleans:** boolean policy fields (`read_only`, `dry_run`, `block_path_traversal`, `circuit_breaker.enabled`, `redaction.enabled`, `redaction.redact_pii`, `redaction.annotate`, `tool_list_shield.enabled`) accept JSON `true`/`false` and the strings `true`/`false`/`yes`/`no`. Anything else is rejected with an error naming the field. Previously the string `"false"` was treated as true.
- **`allowed_roots`:** shell commands are resolved against the first allowed root, following `cd`. Configure `allowed_roots` so `cd ..` followed by a later relative read can be judged. After the working directory leaves the root, only pure builtins (`echo`, `printf`, `true`, `false`, `pwd`, `cd`) may run.

## Command Normalization and Launcher Content (1.3.1)

Rules in `denied_arg_patterns` with `"scope": "command"` are matched against the original argument and against normalized candidate forms:

- **Unquoted shell form:** quotes and backslash escapes are removed, so `'g''i''t' push`, `"g"it push` and `g\it push` are checked as `git push`. Code passed to `sh -c`, `eval`, `$(...)`, backticks and here-documents is normalized too.
- **Git without global options:** options between `git` and its subcommand (`-C`, `-c`, `--git-dir`, `--work-tree`, `--no-pager`, `-P`, ...) are removed, so `git -C . push` is checked as `git push`. Shell commands configured through `git -c alias.x='!...'`, `core.pager`, `core.fsmonitor` and similar keys are checked as commands.
- **Joined literals:** string literals inside list, tuple or array literals, and literals joined with `+`, are joined with spaces, so `python3 -c "subprocess.check_call(['git', 'push'])"` is checked as `git push`.

The original text is always checked as well, so normalization can only add blocks.

**Launcher content.** By default, when a write or edit targets a file that a later command may execute, command-scope patterns are also applied to the written content. Launcher paths include `.git/hooks/*`, `.husky/*`, `package.json`, `Makefile`, `conftest.py`, `test_*.py`, `*_test.py`, shell scripts (`*.sh`, `*.bash`, ...), `setup.py`, `tox.ini`, and `pyproject.toml`. CI workflow files such as `.github/workflows/*` are not launcher paths, because CI runs them rather than a later agent command and they often contain install lines such as `curl ... | sh`; rules meant for workflows should use `"scope": "any"`, which already checks every argument. Documentation such as `README.md` is not a launcher path, so writing instructions that mention a denied command there is still allowed. To turn this off, set `"scan_launcher_content": false` in the policy (or in an agent profile).

**Limits.** A denied command assembled only at runtime (variables built piecewise, base64-decoded scripts) is not reconstructed. Content written to a launcher path is checked even if the file is never run, so a test file that only mentions the denied command is blocked; set `"scan_launcher_content": false` if that matters. Launcher detection is by path. Wrapper options that take a separate argument, such as `sudo -u me`, are not skipped when looking for the git command word.
