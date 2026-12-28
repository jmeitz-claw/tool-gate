# Changelog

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
