# ToolGate (`tool-gate` v1.1.0)

**Live Runtime Stdio MCP Proxy, Spend/Loop Circuit Breaker, and Secret/PII Firewall.**

Zero external dependencies. Pure Python 3.9+ standard library. Sits directly in front of any upstream stdio MCP server (Cursor, Claude Code, Codex, local agents) to enforce runtime allowlists, read-only/dry-run modes, dangerous-argument blocks, hard call & USD/token caps, live retry-loop circuit breakers, live secret/PII redaction on tool outputs *before* they enter LLM context, upstream `tools/list` prompt-injection filtering, and tamper-evident SHA-256 hash-chained audit logs.

## Quick Start

```bash
# Install from wheel or source
pip install --no-deps .

# 1. Scaffold starter policy, Cursor/Claude Code MCP configs, and CI workflow
tool-gate init

# 2. Run the self-contained live stdio proxy demo (spawns real upstream MCP subprocess)
tool-gate demo --out-dir .tool-gate/demo

# 3. Wrap any upstream stdio MCP server live
tool-gate proxy --policy tool-gate.json --agent-id cursor --audit-log .tool-gate/audit.jsonl -- \
  npx -y @modelcontextprotocol/server-filesystem .

# 4. Preview policy impact offline on recorded traces (JSON + PR Markdown + SARIF 2.1.0)
tool-gate replay-audit --policy tool-gate.json --trace traces/ \
  --audit-log .tool-gate/ci-audit.jsonl --out-md .tool-gate/pr.md --out-sarif .tool-gate/out.sarif

# 5. Verify tamper-evident hash-chained audit log
tool-gate audit-verify --log .tool-gate/audit.jsonl

# 6. Validate a policy before rollout (schema, enums, regexes, unknown/typo keys)
tool-gate policy validate --policy tool-gate.json --agent-id cursor
tool-gate policy validate --policy tool-gate.json --strict   # unknown keys fail

# 7. Shadow rollout: evaluate and audit every rule, but never block, redact, or filter
tool-gate proxy --policy tool-gate.json --mode observe --audit-log .tool-gate/audit.jsonl -- \
  npx -y @modelcontextprotocol/server-filesystem .
tool-gate replay-audit --policy tool-gate.json --mode observe --trace traces/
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

Audit logs are created `0600`; existing logs with group/other bits are tightened to `0600`. Appends take an exclusive `flock`, re-read the tail under the lock, write one complete line with `O_APPEND`, so concurrent ToolGate processes sharing one log keep one valid chain. `audit-verify` takes a shared lock and ignores an unfinished trailing partial line (`partial_tail_ignored`).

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

See [`BENCHMARK_OSS.md`](BENCHMARK_OSS.md) for reproducible benchmarks against 7 official `modelcontextprotocol/servers` v2.10.0 schemas, 120 real `nvidia/Open-SWE-Traces` v2.0 trajectories (4,979 calls), live subprocess stdio proxy latency, and the 36-case labeled threat suite.
