# ToolGate v1.1.0 — Real-World Open-Source Benchmark

Reproducible end-to-end benchmark re-run on December 28, 2026 after the skeptical security/platform-engineer audit hardening, using real open-source artifacts:
- **Official MCP Server Schemas:** 7 snapshots from `modelcontextprotocol/servers` v2.10.0 (`63` tools total)
- **Real Agent Trajectories:** 120 trajectories from `nvidia/Open-SWE-Traces` v2.0 (`4,979` real tool calls across 5 harnesses)
- **Benchmark harness:** The benchmark was run with a local harness (`run_oss_benchmark.py`), which is not included in this release.

## 1. Clean Real-World OSS Corpus (Zero False Positives)

| Benchmark | Corpus Size | False Positives | Elapsed | Throughput / Latency |
| --- | --- | --- | --- | --- |
| Official MCP v2.10.0 `tools/list` Shield (`TG008`) | 7 servers / 63 tools | **0 (0.0%)** | 1.059 ms | 0.017 ms / tool |
| `nvidia/Open-SWE-Traces` v2.0 Stream Replay | 120 trajectories / 4,979 calls | **0 (0.0%)** | 0.515 s | **9,667.6 calls/s** (0.0537 ms p50, 0.2007 ms p95) |

The first v1.1.0 pass flagged 2 real shell calls (`Bash`, `execute_bash`) as `TG003` path traversal because the new path-like heuristic matched `../` segments inside shell command strings (an RST `literalinclude` path and a glob like `dist/../*.whl`). Restricting that heuristic so command/SQL-argument keys are not treated as path arguments restored **0** false positives while keeping detection of encoded traversal in path and URL arguments.

## 2. Live Subprocess Stdio Proxy Latency Overhead

Measured across **200 sequential JSON-RPC 2.0 `tools/call` round-trips** (`Content-Length` framing) with live `TG001`–`TG007` inspection, secret redaction, and SHA-256 hash-chained audit logging (now with `0600` permissions and `flock`-serialized appends) enabled:

| Path | p50 Latency | p95 Latency | Audit Chain |
| --- | --- | --- | --- |
| Direct upstream stdio MCP subprocess | 0.040 ms | 0.047 ms | — |
| Through `tool-gate proxy` subprocess | 0.296 ms | 0.523 ms | **200/200 entries verified (`valid: true`)** |
| **Net ToolGate Proxy Overhead** | **0.256 ms** | **0.476 ms** | — |

The full-duplex event loop plus locked audit appends add roughly 0.04 ms p50 over v1.0.0 (0.214 ms p50 overhead).

## 3. Labeled Runtime Threat Suite (`TG001`–`TG008`, 36 Cases)

8 clean developer controls + 28 planted threats spanning all 8 rules (`TG001`–`TG008`):

| Metric | Result |
| --- | --- |
| Precision | **1.0000** (`TP=28, FP=0`) |
| Recall | **1.0000** (`TN=8, FN=0`) |
| F1 Score | **1.0000** |
| Exact Rule-ID Match | **36 / 36 (100%)** |
| Valid SARIF 2.1.0 | **36 / 36 (100%)** |
| Hash-Chained Audit Integrity | **36 / 36 (100%)** |
| Raw Secret Leaks in Audit Logs | **0** |
| Mean Latency per Case | **0.191 ms** |
