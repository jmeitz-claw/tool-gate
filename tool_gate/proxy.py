"""Live stdio MCP JSON-RPC 2.0 proxy and offline trace replay simulator."""
from __future__ import annotations

import fnmatch
import glob
import signal
import io
import json
import os
import queue
import subprocess
import sys
import threading
from typing import Any, BinaryIO, Dict, List, Optional, Sequence, Tuple

from tool_gate import RULES, __version__
from tool_gate.audit import HashChainedAuditLog
from tool_gate.circuit_breaker import (
    SessionState,
    canonical_args_hash,
    estimate_tokens,
)
from tool_gate.policy import (
    Finding,
    PolicyConfig,
    check_arguments,
    check_read_only_or_dry_run,
    check_tool_allowlist,
    filter_tools_list,
)
from tool_gate.redactor import format_redaction_annotation, redact_value

MAX_MESSAGE_BYTES = 16 * 1024 * 1024  # 16 MiB safety bound
MAX_HEADER_LINES = 64
POLICY_BLOCK_CODE = -32001


def read_mcp_message(
    stream: BinaryIO,
    framing: str = "auto",
) -> Tuple[Optional[Dict[str, Any]], str]:
    """Read one JSON-RPC 2.0 message using Content-Length or NDJSON framing.

    Supports arbitrary header ordering (e.g. Content-Type before Content-Length),
    case-insensitive header names, and enforces MAX_MESSAGE_BYTES.
    Returns (message_or_None_on_EOF, detected_framing). A message is a JSON
    object, or a JSON array for legacy JSON-RPC batch requests.
    """
    while True:
        first_line = stream.readline()
        if not first_line:
            return None, framing
        stripped = first_line.strip()
        if not stripped:
            continue

        # NDJSON line detection
        if framing == "ndjson" or (framing == "auto" and stripped.startswith((b"{", b"["))):
            if len(stripped) > MAX_MESSAGE_BYTES:
                raise ValueError("NDJSON message exceeds MAX_MESSAGE_BYTES (%d)" % MAX_MESSAGE_BYTES)
            obj = json.loads(stripped.decode("utf-8"))
            if not isinstance(obj, (dict, list)):
                raise ValueError("JSON-RPC message must be a JSON object or batch array")
            return obj, "ndjson"

        # Content-Length header framing (arbitrary header order)
        headers: Dict[str, str] = {}
        line = first_line
        header_count = 0
        while True:
            header_count += 1
            if header_count > MAX_HEADER_LINES:
                raise ValueError("Too many MCP headers (max %d)" % MAX_HEADER_LINES)
            if line in (b"\r\n", b"\n"):
                break
            if b":" not in line:
                raise ValueError("Malformed MCP header line: %r" % line[:80])
            k_raw, v_raw = line.split(b":", 1)
            headers[k_raw.decode("ascii", errors="replace").strip().lower()] = (
                v_raw.decode("ascii", errors="replace").strip()
            )
            line = stream.readline()
            if not line:
                return None, "content-length"

        cl_str = headers.get("content-length")
        if cl_str is None:
            raise ValueError("Missing Content-Length header in framed MCP message")
        try:
            length = int(cl_str)
        except ValueError:
            raise ValueError("Invalid Content-Length header: %r" % cl_str)
        if length < 0 or length > MAX_MESSAGE_BYTES:
            raise ValueError("Content-Length out of bounds: %d" % length)

        body = stream.read(length)
        if len(body) < length:
            raise EOFError("Truncated MCP message body (%d/%d bytes)" % (len(body), length))
        obj = json.loads(body.decode("utf-8"))
        if not isinstance(obj, (dict, list)):
            raise ValueError("JSON-RPC message must be a JSON object or batch array")
        return obj, "content-length"


def write_mcp_message(
    stream: BinaryIO,
    payload: Any,
    framing: str = "content-length",
) -> None:
    """Write one JSON-RPC 2.0 message (object or batch array) in Content-Length or NDJSON framing."""
    raw = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if framing == "ndjson":
        stream.write(raw + b"\n")
    else:
        header = ("Content-Length: %d\r\n\r\n" % len(raw)).encode("ascii")
        stream.write(header + raw)
    stream.flush()


class ToolGateEngine:
    """Stateless-friendly + session-stateful policy evaluator for live proxy & offline replay."""

    def __init__(
        self,
        policy: PolicyConfig,
        *,
        agent_id: str = "default",
        audit_log: Optional[HashChainedAuditLog] = None,
    ) -> None:
        self.agent_id = agent_id
        self.policy = policy.for_agent(agent_id)
        self.state = SessionState()
        self.audit = audit_log if audit_log is not None else HashChainedAuditLog(None)
        self.findings: List[Finding] = []

    def evaluate_tools_list(
        self,
        tools: List[Any],
    ) -> Tuple[List[Any], List[Finding], bool]:
        """Inspect upstream tools/list response (TG008) and learn readOnlyHint metadata.

        Returns (safe_tools, findings, blocked_entire_list).
        """
        safe_tools, findings = filter_tools_list(self.policy, tools)
        for item in safe_tools:
            if isinstance(item, dict) and isinstance(item.get("name"), str):
                ann = item.get("annotations")
                if isinstance(ann, dict) and isinstance(ann.get("readOnlyHint"), bool):
                    self.state.tool_read_only_hints[item["name"]] = ann["readOnlyHint"]

        observe = self.policy.mode == "observe"
        blocked_all = bool(findings and self.policy.tool_list_shield_mode == "block") and not observe
        if findings:
            self.findings.extend(findings)
            for f in findings:
                dec = "observe" if observe else ("block" if blocked_all else "filter")
                self.state.record_decision(dec)
                self.audit.append(
                    method="tools/list",
                    decision=dec,
                    agent_id=self.agent_id,
                    tool_name=f.tool_name,
                    rule_ids=[f.rule_id],
                    message=f.message,
                )
        else:
            self.audit.append(
                method="tools/list",
                decision="allow",
                agent_id=self.agent_id,
                tool_name=None,
                rule_ids=[],
                message="Allowed %d upstream tool(s)" % len(safe_tools),
            )
        if observe:
            return list(tools), findings, False
        return safe_tools, findings, blocked_all

    def evaluate_tool_call_request(
        self,
        tool_name: str,
        arguments: Any,
        *,
        now: Optional[float] = None,
    ) -> Tuple[str, List[Finding], str, int, float]:
        """Run TG001-TG006 pre-call checks.

        Returns (decision, findings, args_hash, req_tokens, projected_cost_usd)
        where decision is one of 'allow', 'block', 'dry_run'.
        """
        args_hash = canonical_args_hash(arguments)
        req_tokens = estimate_tokens({"name": tool_name, "arguments": arguments})
        pre_findings: List[Finding] = []

        # TG001: allowlist / denylist
        f1 = check_tool_allowlist(self.policy, tool_name)
        if f1 is not None:
            pre_findings.append(f1)

        # TG002: read-only / dry-run
        hint = self.state.tool_read_only_hints.get(tool_name)
        f2 = check_read_only_or_dry_run(self.policy, tool_name, read_only_hint=hint)
        if f2 is not None:
            pre_findings.append(f2)

        # TG003: dangerous arguments / path traversal / symlink escape / denied domains
        pre_findings.extend(check_arguments(self.policy, tool_name, arguments))

        # TG004: call caps & rate limit
        cap_msg = self.state.check_rate_and_caps(
            tool_name,
            max_calls_total=self.policy.max_calls_total,
            max_calls_per_tool=self.policy.max_calls_per_tool,
            default_max_calls_per_tool=self.policy.default_max_calls_per_tool,
            rate_limit_window_sec=self.policy.rate_limit_window_sec,
            rate_limit_max_calls=self.policy.rate_limit_max_calls,
            now=now,
        )
        if cap_msg is not None:
            pre_findings.append(
                Finding(
                    rule_id="TG004",
                    severity=RULES["TG004"]["severity"],
                    action="block",
                    tool_name=tool_name,
                    message=cap_msg,
                )
            )

        # TG005: USD spend & token budget
        budget_msg, call_cost = self.state.check_budget(
            tool_name,
            req_tokens,
            max_spend_usd=self.policy.max_spend_usd,
            max_tokens=self.policy.max_tokens,
            tool_costs_usd=self.policy.tool_costs_usd,
            default_tool_cost_usd=self.policy.default_tool_cost_usd,
            usd_per_1k_tokens=self.policy.usd_per_1k_tokens,
        )
        if budget_msg is not None:
            pre_findings.append(
                Finding(
                    rule_id="TG005",
                    severity=RULES["TG005"]["severity"],
                    action="block",
                    tool_name=tool_name,
                    message=budget_msg,
                )
            )

        # TG006: retry-loop / ping-pong circuit breaker
        cb_exempt = any(
            fnmatch.fnmatchcase(tool_name, pat) for pat in self.policy.circuit_breaker_exempt_tools
        )
        cb_msg = self.state.check_circuit_breaker(
            tool_name,
            args_hash,
            enabled=self.policy.circuit_breaker_enabled and not cb_exempt,
            max_identical_consecutive=self.policy.max_identical_consecutive,
            max_ping_pong_cycles=self.policy.max_ping_pong_cycles,
        )
        if cb_msg is not None:
            pre_findings.append(
                Finding(
                    rule_id="TG006",
                    severity=RULES["TG006"]["severity"],
                    action="block",
                    tool_name=tool_name,
                    message=cb_msg,
                )
            )

        if pre_findings and self.policy.mode == "observe":
            # Shadow mode: record what WOULD have happened, but forward the call.
            self.findings.extend(pre_findings)
            would = "dry_run" if all(f.action == "dry_run" for f in pre_findings) else "block"
            self.state.record_decision("observe")
            self.audit.append(
                method="tools/call",
                decision="observe",
                agent_id=self.agent_id,
                tool_name=tool_name,
                rule_ids=[f.rule_id for f in pre_findings],
                message="observe: would %s: %s" % (would, "; ".join(f.message for f in pre_findings)),
                args_sha256=args_hash,
                tokens_est=req_tokens,
                spend_usd=0.0,
            )
            self.state.commit_call_request(tool_name, args_hash, req_tokens, call_cost, now=now)
            return "allow", pre_findings, args_hash, req_tokens, call_cost

        if pre_findings:
            self.findings.extend(pre_findings)
            # If every finding is dry_run (only TG002 in dry_run mode), return dry_run
            if all(f.action == "dry_run" for f in pre_findings):
                decision = "dry_run"
            else:
                decision = "block"
            self.state.record_decision(decision)
            self.audit.append(
                method="tools/call",
                decision=decision,
                agent_id=self.agent_id,
                tool_name=tool_name,
                rule_ids=[f.rule_id for f in pre_findings],
                message="; ".join(f.message for f in pre_findings),
                args_sha256=args_hash,
                tokens_est=req_tokens,
                spend_usd=0.0,
            )
            return decision, pre_findings, args_hash, req_tokens, 0.0

        # Allowed -> commit call counters, history, and request spend
        self.state.commit_call_request(
            tool_name, args_hash, req_tokens, call_cost, now=now
        )
        return "allow", [], args_hash, req_tokens, call_cost

    def evaluate_tool_call_response(
        self,
        tool_name: str,
        result_payload: Any,
        *,
        args_hash: str,
        req_tokens: int,
        req_cost_usd: float,
    ) -> Tuple[Any, str, List[Finding]]:
        """Run TG007 live secret/PII redaction and response token/spend accounting."""
        resp_tokens = estimate_tokens(result_payload)
        resp_cost = self.state.commit_call_response(
            resp_tokens, usd_per_1k_tokens=self.policy.usd_per_1k_tokens
        )
        total_call_tokens = req_tokens + resp_tokens
        total_call_cost = req_cost_usd + resp_cost

        if not self.policy.redaction_enabled:
            self.state.record_decision("allow")
            self.audit.append(
                method="tools/call",
                decision="allow",
                agent_id=self.agent_id,
                tool_name=tool_name,
                rule_ids=[],
                message="Allowed",
                args_sha256=args_hash,
                tokens_est=total_call_tokens,
                spend_usd=total_call_cost,
            )
            return result_payload, "allow", []

        redacted_payload, counts = redact_value(
            result_payload,
            redact_secrets=True,
            redact_pii=self.policy.redact_pii,
        )
        if counts and self.policy.mode == "observe":
            ann = format_redaction_annotation(counts)
            finding = Finding(
                rule_id="TG007",
                severity=RULES["TG007"]["severity"],
                action="observe",
                tool_name=tool_name,
                message="observe: would redact: " + ann,
                details={"redaction_counts": dict(sorted(counts.items()))},
            )
            self.findings.append(finding)
            self.state.record_decision("observe")
            self.audit.append(
                method="tools/call",
                decision="observe",
                agent_id=self.agent_id,
                tool_name=tool_name,
                rule_ids=["TG007"],
                message=finding.message,
                args_sha256=args_hash,
                redaction_counts=counts,
                tokens_est=total_call_tokens,
                spend_usd=total_call_cost,
            )
            return result_payload, "allow", [finding]
        if counts:
            ann = format_redaction_annotation(counts)
            action = "block" if self.policy.redaction_action == "block" else "redact"
            finding = Finding(
                rule_id="TG007",
                severity=RULES["TG007"]["severity"],
                action=action,
                tool_name=tool_name,
                message=ann,
                details={"redaction_counts": dict(sorted(counts.items()))},
            )
            self.findings.append(finding)
            self.state.record_decision(action)
            self.audit.append(
                method="tools/call",
                decision=action,
                agent_id=self.agent_id,
                tool_name=tool_name,
                rule_ids=["TG007"],
                message=ann,
                args_sha256=args_hash,
                redaction_counts=counts,
                tokens_est=total_call_tokens,
                spend_usd=total_call_cost,
            )
            if action == "block":
                return None, "block", [finding]

            # Annotate MCP content list if present and annotate=True
            if self.policy.redaction_annotate and isinstance(redacted_payload, dict):
                content = redacted_payload.get("content")
                if isinstance(content, list):
                    redacted_payload = dict(redacted_payload)
                    redacted_payload["content"] = list(content) + [
                        {"type": "text", "text": ann}
                    ]
            return redacted_payload, "redact", [finding]

        self.state.record_decision("allow")
        self.audit.append(
            method="tools/call",
            decision="allow",
            agent_id=self.agent_id,
            tool_name=tool_name,
            rule_ids=[],
            message="Allowed",
            args_sha256=args_hash,
            tokens_est=total_call_tokens,
            spend_usd=total_call_cost,
        )
        return result_payload, "allow", []

    def build_report(self, *, audit_verified: Optional[bool] = None) -> Dict[str, Any]:
        counts = dict(self.state.decision_counts)
        total_inspected = (
            counts.get("allow", 0)
            + counts.get("block", 0)
            + counts.get("redact", 0)
            + counts.get("dry_run", 0)
        )
        return {
            "version": __version__,
            "agent_id": self.agent_id,
            "passed": len(self.findings) == 0,
            "audit_verified": audit_verified,
            "summary": {
                "total_calls": total_inspected,
                "allow": counts.get("allow", 0),
                "block": counts.get("block", 0),
                "redact": counts.get("redact", 0),
                "dry_run": counts.get("dry_run", 0),
                "filter": counts.get("filter", 0),
                "total_tokens": self.state.total_tokens,
                "total_spend_usd": round(self.state.total_spend_usd, 6),
                "findings_count": len(self.findings),
            },
            "findings": [f.to_dict() for f in self.findings],
        }


class _Sink:
    """Serialized writer for client-bound messages (main loop + nothing else writes)."""

    def __init__(self, stream: BinaryIO) -> None:
        self.stream = stream
        self.lock = threading.Lock()

    def write(self, payload: Any, framing: str) -> None:
        with self.lock:
            write_mcp_message(self.stream, payload, framing=framing)


def build_block_response(
    req_id: Any,
    findings: List[Finding],
    *,
    style: str = "tool_error",
    prefix: str = "ToolGate blocked tool call",
) -> Dict[str, Any]:
    """Build the client-visible response for a policy-blocked tools/call.

    Default style "tool_error" returns a valid MCP tools/call result with
    isError=true so agent hosts surface the denial to the model as a tool error
    (instead of a transport-level JSON-RPC failure). "jsonrpc_error" keeps the
    legacy JSON-RPC error (code -32001).
    """
    rule_ids = sorted({f.rule_id for f in findings})
    text = "%s [%s]: %s" % (prefix, ",".join(rule_ids), "; ".join(f.message for f in findings))
    if style == "jsonrpc_error":
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "error": {
                "code": POLICY_BLOCK_CODE,
                "message": text,
                "data": {
                    "rule_ids": rule_ids,
                    "findings": [f.to_dict() for f in findings],
                },
            },
        }
    return {
        "jsonrpc": "2.0",
        "id": req_id,
        "result": {
            "content": [{"type": "text", "text": text}],
            "isError": True,
        },
    }


class ToolGateProxy:
    """Live stdio MCP proxy wrapping any upstream MCP server subprocess.

    Full-duplex: client stdin and upstream stdout are read by independent
    threads and multiplexed through one event queue, so server-initiated
    requests (roots/list, sampling, elicitation), progress notifications, and
    client responses/cancellations flow in both directions without waiting for
    an in-flight client request to finish. Upstream stderr is drained and
    forwarded to the proxy's stderr. Legacy JSON-RPC batch arrays are handled
    element-wise.
    """

    def __init__(
        self,
        upstream_cmd: Sequence[str],
        policy: PolicyConfig,
        *,
        agent_id: str = "default",
        audit_log_path: Optional[str] = None,
        framing: str = "auto",
        upstream_framing: str = "auto",
    ) -> None:
        if not upstream_cmd:
            raise ValueError("upstream_cmd must not be empty")
        self.upstream_cmd = list(upstream_cmd)
        self.framing = framing
        self.upstream_framing = upstream_framing
        self.audit = HashChainedAuditLog(audit_log_path)
        self.engine = ToolGateEngine(policy, agent_id=agent_id, audit_log=self.audit)
        self._proc: Optional[subprocess.Popen[bytes]] = None
        self._events: "queue.Queue[Tuple[str, Any]]" = queue.Queue()
        self._detected_up_framing: str = (
            "content-length" if upstream_framing == "auto" else upstream_framing
        )
        self._client_framing: str = "ndjson" if framing == "ndjson" else "content-length"
        # Pending client->server requests awaiting an upstream response.
        self._pending: Dict[Any, Dict[str, Any]] = {}
        self._sink: Optional[_Sink] = None
        self._stop = threading.Event()
        self._client_eof = False

    # ----- readers -------------------------------------------------------
    def _upstream_reader(self, stdout: BinaryIO) -> None:
        try:
            while True:
                msg, det = read_mcp_message(stdout, framing=self.upstream_framing)
                if msg is None:
                    self._events.put(("up_eof", None))
                    return
                if self.upstream_framing == "auto" and det in ("content-length", "ndjson"):
                    self._detected_up_framing = det
                self._events.put(("up", msg))
        except Exception as exc:
            self._events.put(("up_error", exc))

    def _client_reader(self, cin: BinaryIO) -> None:
        try:
            while True:
                try:
                    msg, det = read_mcp_message(cin, framing=self.framing)
                except (ValueError, EOFError, json.JSONDecodeError) as exc:
                    self._events.put(("client_parse_error", exc))
                    return
                if msg is None:
                    self._events.put(("client_eof", None))
                    return
                self._events.put(("client", (msg, det)))
        except Exception as exc:  # pragma: no cover - defensive
            self._events.put(("client_parse_error", exc))

    def _stderr_pump(self, stderr: BinaryIO) -> None:
        """Drain upstream stderr and forward it without ever blocking the MCP stream.

        The proxy's own stderr is switched to non-blocking writes; if the parent
        process is not reading it and the pipe fills, excess stderr is dropped
        (and counted) instead of stalling the upstream server.
        """
        out_fd: Optional[int]
        try:
            out_fd = sys.stderr.fileno()
            os.set_blocking(out_fd, False)
        except (OSError, ValueError, AttributeError, io.UnsupportedOperation):
            out_fd = None
        self.stderr_dropped_bytes = 0
        try:
            while True:
                chunk = stderr.read1(65536) if hasattr(stderr, "read1") else stderr.read(4096)
                if not chunk:
                    return
                if out_fd is None:
                    continue
                view = memoryview(chunk)
                while view:
                    try:
                        n = os.write(out_fd, view)
                        view = view[n:]
                    except BlockingIOError:
                        self.stderr_dropped_bytes += len(view)
                        break
                    except (OSError, ValueError):
                        out_fd = None
                        break
        except (OSError, ValueError):
            return

    def _upstream_out_framing(self) -> str:
        if self.upstream_framing == "auto":
            return self._client_framing
        return self.upstream_framing

    def _send_to_upstream(self, msg: Any) -> None:
        assert self._proc is not None and self._proc.stdin is not None
        write_mcp_message(self._proc.stdin, msg, framing=self._upstream_out_framing())

    def _to_client(self, payload: Any) -> None:
        assert self._sink is not None
        self._sink.write(payload, self._client_framing)

    # ----- redaction of relayed upstream traffic -------------------------
    def _redact_relayed(self, msg: Any) -> Any:
        pol = self.engine.policy
        if not pol.redaction_enabled or pol.mode == "observe":
            return msg
        red, counts = redact_value(msg, redact_secrets=True, redact_pii=pol.redact_pii)
        return red if counts else msg

    # ----- client message handling ---------------------------------------
    def _handle_client_payload(self, payload: Any) -> List[Dict[str, Any]]:
        """Handle one client payload (object or batch). Returns immediate replies."""
        if isinstance(payload, list):
            if not payload:
                return [{
                    "jsonrpc": "2.0",
                    "id": None,
                    "error": {"code": -32600, "message": "Invalid Request: empty batch"},
                }]
            replies: List[Dict[str, Any]] = []
            batch_pending: List[Any] = []
            for item in payload:
                if not isinstance(item, dict):
                    replies.append({
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32600, "message": "Invalid Request"},
                    })
                    continue
                r = self._handle_client_object(item, batch=batch_pending)
                if r is not None:
                    replies.append(r)
            if batch_pending:
                self._batches.append({"ids": batch_pending, "replies": replies})
                return []
            return [replies] if replies else []
        if not isinstance(payload, dict):
            return [{
                "jsonrpc": "2.0",
                "id": None,
                "error": {"code": -32600, "message": "Invalid Request"},
            }]
        r = self._handle_client_object(payload, batch=None)
        return [r] if r is not None else []

    def _handle_client_object(
        self, msg: Dict[str, Any], batch: Optional[List[Any]]
    ) -> Optional[Dict[str, Any]]:
        method = msg.get("method")
        has_id = "id" in msg
        req_id = msg.get("id")

        # Client response to a server-initiated request -> forward upstream.
        if method is None and has_id:
            try:
                self._send_to_upstream(msg)
            except (BrokenPipeError, OSError):
                pass
            return None

        # Notifications (no id) -> forward directly, except tools/call.
        # A tools/call without an id is still an invocation and must pass policy.
        if not has_id and method != "tools/call":
            try:
                self._send_to_upstream(msg)
            except (BrokenPipeError, OSError):
                pass
            return None

        if method == "tools/call":
            params = msg.get("params") or {}
            if not isinstance(params, dict) or not isinstance(params.get("name"), str):
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32602,
                        "message": "Invalid params: tools/call requires string 'name'",
                    },
                }
            tool_name = params["name"]
            arguments = params.get("arguments") or {}
            decision, pre_findings, args_hash, req_tokens, req_cost = (
                self.engine.evaluate_tool_call_request(tool_name, arguments)
            )
            style = self.engine.policy.block_response
            if decision == "block":
                if not has_id:
                    return None
                return build_block_response(req_id, pre_findings, style=style)
            if decision == "dry_run":
                if not has_id:
                    return None
                return {
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": "[ToolGate DRY-RUN TG002] Would have called '%s' (blocked in dry-run mode)."
                                % tool_name,
                            }
                        ],
                        "isError": False,
                    },
                }
            kind = "tools/call"
        elif method == "tools/list":
            kind = "tools/list"
            tool_name = ""
            args_hash, req_tokens, req_cost = "", 0, 0.0
        else:
            kind = "passthrough"
            tool_name = ""
            args_hash, req_tokens, req_cost = "", 0, 0.0

        try:
            self._send_to_upstream(msg)
        except (BrokenPipeError, OSError):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32603, "message": "Upstream MCP server pipe closed"},
            }
        if not has_id:
            # A notification expects no response; tracking it would leave a
            # batch waiting forever for a reply that never comes.
            return None
        self._pending[req_id] = {
            "kind": kind,
            "tool_name": tool_name,
            "args_hash": args_hash,
            "req_tokens": req_tokens,
            "req_cost": req_cost,
            "batch": batch,
        }
        if batch is not None:
            batch.append(req_id)
        return None

    # ----- upstream message handling -------------------------------------
    def _handle_upstream_object(self, msg: Dict[str, Any]) -> None:
        is_response = "method" not in msg and "id" in msg and ("result" in msg or "error" in msg)
        if not is_response:
            # Server-initiated request or notification: relay immediately.
            self._to_client(self._redact_relayed(msg))
            return
        req_id = msg.get("id")
        pend = self._pending.pop(req_id, None)
        if pend is None:
            self._to_client(self._redact_relayed(msg))
            return
        out = self._process_pending_response(req_id, pend, msg)
        batch = pend.get("batch")
        if batch is None:
            if out is not None:
                self._to_client(out)
            return
        for b in self._batches:
            if b["ids"] is batch:
                if out is not None:
                    b["replies"].append(out)
                b["ids"] = [i for i in b["ids"] if i != req_id]
                if not b["ids"]:
                    self._batches.remove(b)
                    if b["replies"]:
                        self._to_client(b["replies"])
                break

    def _process_pending_response(
        self, req_id: Any, pend: Dict[str, Any], up_resp: Dict[str, Any]
    ) -> Optional[Dict[str, Any]]:
        kind = pend["kind"]
        style = self.engine.policy.block_response
        if kind == "tools/call":
            tool_name = pend["tool_name"]
            args_hash = pend["args_hash"]
            if "result" in up_resp:
                red_result, resp_dec, resp_findings = self.engine.evaluate_tool_call_response(
                    tool_name,
                    up_resp["result"],
                    args_hash=args_hash,
                    req_tokens=pend["req_tokens"],
                    req_cost_usd=pend["req_cost"],
                )
                if resp_dec == "block":
                    return build_block_response(
                        req_id,
                        resp_findings,
                        style=style,
                        prefix="ToolGate blocked tool output",
                    )
                out_resp = dict(up_resp)
                out_resp["result"] = red_result
                return out_resp
            self.engine.state.record_decision("allow")
            self.audit.append(
                method="tools/call",
                decision="allow",
                agent_id=self.engine.agent_id,
                tool_name=tool_name,
                rule_ids=[],
                message="Upstream returned error response",
                args_sha256=args_hash,
                tokens_est=pend["req_tokens"],
                spend_usd=pend["req_cost"],
            )
            return self._redact_relayed(up_resp)

        if kind == "tools/list":
            result = up_resp.get("result")
            if isinstance(result, dict) and isinstance(result.get("tools"), list):
                safe_tools, shield_findings, blocked_all = self.engine.evaluate_tools_list(
                    result["tools"]
                )
                if blocked_all:
                    return {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {
                            "code": POLICY_BLOCK_CODE,
                            "message": "ToolGate blocked tools/list [TG008]: poisoned upstream tool description detected",
                            "data": {
                                "rule_ids": ["TG008"],
                                "findings": [f.to_dict() for f in shield_findings],
                            },
                        },
                    }
                new_res = dict(result)
                new_res["tools"] = safe_tools
                out_resp = dict(up_resp)
                out_resp["result"] = new_res
                return out_resp
            return up_resp

        return up_resp

    def _fail_pending(self, message: str) -> None:
        for req_id, pend in list(self._pending.items()):
            err = {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32603, "message": message},
            }
            batch = pend.get("batch")
            if batch is None:
                self._to_client(err)
            else:
                for b in self._batches:
                    if b["ids"] is batch:
                        b["replies"].append(err)
                        b["ids"] = [i for i in b["ids"] if i != req_id]
                        if not b["ids"]:
                            self._batches.remove(b)
                            if b["replies"]:
                                self._to_client(b["replies"])
                        break
        self._pending.clear()

    # ----- main loop -------------------------------------------------------
    def run(
        self,
        client_in: Optional[BinaryIO] = None,
        client_out: Optional[BinaryIO] = None,
    ) -> int:
        cin = client_in if client_in is not None else sys.stdin.buffer
        cout = client_out if client_out is not None else sys.stdout.buffer
        self._sink = _Sink(cout)
        self._batches: List[Dict[str, Any]] = []

        self._proc = subprocess.Popen(
            self.upstream_cmd,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        assert self._proc.stdout is not None and self._proc.stdin is not None
        threading.Thread(target=self._upstream_reader, args=(self._proc.stdout,), daemon=True).start()
        threading.Thread(target=self._client_reader, args=(cin,), daemon=True).start()
        if self._proc.stderr is not None:
            threading.Thread(target=self._stderr_pump, args=(self._proc.stderr,), daemon=True).start()

        prev_handlers: Dict[int, Any] = {}
        if threading.current_thread() is threading.main_thread():
            for sig in (signal.SIGTERM, signal.SIGINT):
                try:
                    prev_handlers[sig] = signal.signal(sig, self._on_signal)
                except (ValueError, OSError):
                    pass

        up_done = False
        try:
            while not self._stop.is_set():
                try:
                    kind, payload = self._events.get(timeout=0.2)
                except queue.Empty:
                    if self._client_eof and not self._pending:
                        break
                    continue

                if kind == "client":
                    msg, det = payload
                    if self.framing == "auto" and det in ("content-length", "ndjson"):
                        self._client_framing = det
                    for reply in self._handle_client_payload(msg):
                        self._to_client(reply)
                elif kind == "client_parse_error":
                    self._to_client({
                        "jsonrpc": "2.0",
                        "id": None,
                        "error": {"code": -32700, "message": "Parse error: %s" % payload},
                    })
                    self._client_eof = True
                    # Client is gone: close upstream stdin so it can exit even if a
                    # request is still pending (e.g. upstream waiting on roots/list).
                    self._close_upstream_stdin()
                    if not self._pending:
                        break
                elif kind == "client_eof":
                    self._client_eof = True
                    # Client is gone: close upstream stdin so it can exit even if a
                    # request is still pending (e.g. upstream waiting on roots/list).
                    self._close_upstream_stdin()
                    if not self._pending:
                        break
                elif kind == "up":
                    items = payload if isinstance(payload, list) else [payload]
                    for item in items:
                        if isinstance(item, dict):
                            self._handle_upstream_object(item)
                elif kind == "up_eof":
                    up_done = True
                    self._fail_pending("Upstream MCP server exited unexpectedly")
                    break
                elif kind == "up_error":
                    up_done = True
                    self._fail_pending("Upstream MCP protocol error: %s" % payload)
                    break
        finally:
            self._shutdown_upstream()
            for sig, handler in prev_handlers.items():
                try:
                    signal.signal(sig, handler)
                except (ValueError, OSError):
                    pass
        if self._stop.is_set():
            # A daemon reader thread is still blocked inside stdin's buffered
            # read; normal interpreter shutdown would abort with
            # "_enter_buffered_busy". Flush and exit directly instead.
            for stream in (cout, sys.stderr):
                try:
                    stream.flush()
                except (OSError, ValueError, AttributeError):
                    pass
            os._exit(0)
        return 0

    def _on_signal(self, signum: int, frame: Any) -> None:
        self._stop.set()
        proc = self._proc
        if proc is not None:
            try:
                if proc.stdin and not proc.stdin.closed:
                    proc.stdin.close()
            except OSError:
                pass

    def _close_upstream_stdin(self) -> None:
        proc = self._proc
        if proc is None:
            return
        try:
            if proc.stdin and not proc.stdin.closed:
                proc.stdin.close()
        except OSError:
            pass

    def _shutdown_upstream(self) -> None:
        proc = self._proc
        if proc is None:
            return
        try:
            if proc.stdin and not proc.stdin.closed:
                proc.stdin.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            proc.terminate()
            try:
                proc.wait(timeout=2.0)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2.0)
        for pipe in (proc.stdout, proc.stderr):
            try:
                if pipe and not pipe.closed:
                    pipe.close()
            except OSError:
                pass


def _parse_tool_args(raw_args: Any) -> Any:
    if isinstance(raw_args, str):
        s = raw_args.strip()
        if not s:
            return {}
        try:
            return json.loads(s)
        except json.JSONDecodeError:
            return {"raw": raw_args}
    if raw_args is None:
        return {}
    return raw_args


def load_trace_events(trace_path: str) -> List[Dict[str, Any]]:
    """Load recorded tool call / tools_list events from JSON, JSONL, or a directory of traces.

    Supports:
      1. ToolGate replay JSONL: {"type": "tools/call", "tool_name": ..., "arguments": ..., "output": ...}
         or {"type": "tools/list", "tools": [...]}
      2. OpenAI / Open-SWE-Traces trajectory JSON: {"messages": [{"role": "assistant", "tool_calls": [...]}, {"role": "tool", ...}]}
    """
    if not os.path.exists(trace_path):
        raise FileNotFoundError("Trace path not found: %s" % trace_path)

    files: List[str] = []
    if os.path.isdir(trace_path):
        for p in sorted(glob.glob(os.path.join(trace_path, "*"))):
            if os.path.isfile(p) and p.endswith((".json", ".jsonl")):
                if os.path.basename(p).upper() == "MANIFEST.JSON":
                    continue
                files.append(p)
        if not files:
            raise ValueError("No .json or .jsonl trace files found in directory: %s" % trace_path)
    else:
        files = [trace_path]

    events: List[Dict[str, Any]] = []
    for fpath in files:
        if fpath.endswith(".jsonl"):
            with open(fpath, "r", encoding="utf-8") as fh:
                line_count = 0
                for line_no, raw_line in enumerate(fh, start=1):
                    s = raw_line.strip()
                    if not s:
                        continue
                    line_count += 1
                    try:
                        obj = json.loads(s)
                    except json.JSONDecodeError as exc:
                        raise ValueError("Malformed JSONL at %s:%d: %s" % (fpath, line_no, exc))
                    if not isinstance(obj, dict):
                        raise ValueError("Expected JSON object at %s:%d" % (fpath, line_no))
                    events.extend(_normalize_event_obj(obj))
                if line_count == 0:
                    raise ValueError("Empty JSONL trace file: %s" % fpath)
        else:
            with open(fpath, "r", encoding="utf-8") as fh:
                try:
                    obj = json.load(fh)
                except json.JSONDecodeError as exc:
                    raise ValueError("Malformed JSON in %s: %s" % (fpath, exc))
            if isinstance(obj, list):
                for item in obj:
                    if isinstance(item, dict):
                        events.extend(_normalize_event_obj(item))
            elif isinstance(obj, dict):
                events.extend(_normalize_event_obj(obj))
            else:
                raise ValueError("Unsupported JSON root in %s" % fpath)
    return events


def _normalize_event_obj(obj: Dict[str, Any]) -> List[Dict[str, Any]]:
    # Open-SWE-Traces / OpenAI chat trajectory format
    if isinstance(obj.get("messages"), list):
        msgs = obj["messages"]
        tool_outputs: Dict[str, Any] = {}
        for m in msgs:
            if isinstance(m, dict) and m.get("role") == "tool" and m.get("tool_call_id"):
                tool_outputs[str(m["tool_call_id"])] = m.get("content", "")
        out: List[Dict[str, Any]] = []
        for m in msgs:
            if not isinstance(m, dict):
                continue
            tcs = m.get("tool_calls")
            if isinstance(tcs, list):
                for tc in tcs:
                    if not isinstance(tc, dict):
                        continue
                    fn = tc.get("function") or {}
                    name = fn.get("name") or tc.get("name")
                    if not isinstance(name, str) or not name:
                        continue
                    args = _parse_tool_args(fn.get("arguments", tc.get("arguments")))
                    cid = str(tc.get("id") or "")
                    out.append({
                        "type": "tools/call",
                        "tool_name": name,
                        "arguments": args,
                        "output": tool_outputs.get(cid, ""),
                    })
        return out

    # Explicit tools/list event (or MCPLock lockfile with tools list)
    ev_type = obj.get("type") or obj.get("method")
    if ev_type == "tools/list" or (ev_type is None and isinstance(obj.get("tools"), list)):
        return [{"type": "tools/list", "tools": obj.get("tools") or []}]

    # Generic tools/call event
    tool_name = obj.get("tool_name") or obj.get("tool") or obj.get("name")
    if isinstance(tool_name, str) and tool_name:
        return [{
            "type": "tools/call",
            "tool_name": tool_name,
            "arguments": _parse_tool_args(obj.get("arguments", obj.get("args", {}))),
            "output": obj.get("output", obj.get("result", "")),
        }]

    return []


def replay_events(
    policy: PolicyConfig,
    events: Sequence[Dict[str, Any]],
    *,
    agent_id: str = "default",
    audit_log_path: Optional[str] = None,
) -> Dict[str, Any]:
    """Offline dry-run / policy simulation over recorded tool calls & tools/list events."""
    audit = HashChainedAuditLog(audit_log_path)
    engine = ToolGateEngine(policy, agent_id=agent_id, audit_log=audit)
    for ev in events:
        if ev.get("type") == "tools/list":
            engine.evaluate_tools_list(ev.get("tools") or [])
        elif ev.get("type") == "tools/call":
            tname = str(ev["tool_name"])
            args = ev.get("arguments") or {}
            decision, _pre, args_hash, req_tokens, req_cost = (
                engine.evaluate_tool_call_request(tname, args)
            )
            if decision == "allow":
                engine.evaluate_tool_call_response(
                    tname,
                    ev.get("output", ""),
                    args_hash=args_hash,
                    req_tokens=req_tokens,
                    req_cost_usd=req_cost,
                )
    return engine.build_report()
