"""Live retry-loop circuit breaker, call counters, and spend/token tracker."""
from __future__ import annotations

import hashlib
import json
import math
import time
from collections import deque
from typing import Any, Dict, List, Optional, Tuple


def canonical_args_hash(arguments: Any) -> str:
    """Deterministic SHA-256 of canonicalized tool arguments."""
    try:
        blob = json.dumps(arguments, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    except TypeError:
        blob = repr(arguments)
    return hashlib.sha256(blob.encode("utf-8", errors="replace")).hexdigest()


def estimate_tokens(payload: Any) -> int:
    """Fast deterministic token estimator (~4 chars per token)."""
    if payload is None:
        return 0
    if isinstance(payload, str):
        n = len(payload)
    else:
        try:
            n = len(json.dumps(payload, separators=(",", ":"), ensure_ascii=False))
        except TypeError:
            n = len(repr(payload))
    if n == 0:
        return 0
    return max(1, int(math.ceil(n / 4.0)))


class SessionState:
    """Tracks live session call counts, spend/tokens, retry loops, and tool metadata."""

    def __init__(self) -> None:
        self.total_calls: int = 0
        self.per_tool_calls: Dict[str, int] = {}
        self.call_timestamps: Any = deque()
        self.rate_window_sec: Optional[float] = None
        self.total_tokens: int = 0
        self.total_spend_usd: float = 0.0
        # Recent (tool_name, args_hash) tuples for loop detection
        self.history: List[Tuple[str, str]] = []
        # Learned upstream tool annotations: tool_name -> readOnlyHint (Optional[bool])
        self.tool_read_only_hints: Dict[str, Optional[bool]] = {}
        # Findings summary counters
        self.decision_counts: Dict[str, int] = {
            "allow": 0,
            "block": 0,
            "redact": 0,
            "dry_run": 0,
            "filter": 0,
        }

    def record_decision(self, decision: str) -> None:
        self.decision_counts[decision] = self.decision_counts.get(decision, 0) + 1

    def check_rate_and_caps(
        self,
        tool_name: str,
        *,
        max_calls_total: Optional[int],
        max_calls_per_tool: Dict[str, int],
        default_max_calls_per_tool: Optional[int],
        rate_limit_window_sec: Optional[float],
        rate_limit_max_calls: Optional[int],
        now: Optional[float] = None,
    ) -> Optional[str]:
        """Return a violation message if TG004 cap would be exceeded, else None."""
        if max_calls_total is not None and (self.total_calls + 1) > max_calls_total:
            return "Session call cap exceeded (%d/%d calls)" % (
                self.total_calls + 1,
                max_calls_total,
            )

        tool_cap = max_calls_per_tool.get(tool_name, default_max_calls_per_tool)
        current_tool_calls = self.per_tool_calls.get(tool_name, 0)
        if tool_cap is not None and (current_tool_calls + 1) > tool_cap:
            return "Per-tool call cap exceeded for '%s' (%d/%d calls)" % (
                tool_name,
                current_tool_calls + 1,
                tool_cap,
            )

        if (
            rate_limit_window_sec is not None
            and rate_limit_window_sec > 0
            and rate_limit_max_calls is not None
        ):
            ts = time.monotonic() if now is None else now
            self.rate_window_sec = rate_limit_window_sec
            cutoff = ts - rate_limit_window_sec
            while self.call_timestamps and self.call_timestamps[0] < cutoff:
                self.call_timestamps.popleft()
            recent = self.call_timestamps
            if (len(recent) + 1) > rate_limit_max_calls:
                return "Rate limit exceeded (%d calls in %.1fs window, max %d)" % (
                    len(recent) + 1,
                    rate_limit_window_sec,
                    rate_limit_max_calls,
                )

        return None

    def check_budget(
        self,
        tool_name: str,
        request_tokens: int,
        *,
        max_spend_usd: Optional[float],
        max_tokens: Optional[int],
        tool_costs_usd: Dict[str, float],
        default_tool_cost_usd: float,
        usd_per_1k_tokens: float,
    ) -> Tuple[Optional[str], float]:
        """Check whether this call would exceed TG005 USD or token budget.

        Returns (violation_message_or_None, projected_call_cost_usd).
        """
        base_cost = tool_costs_usd.get(tool_name, default_tool_cost_usd)
        token_cost = (request_tokens / 1000.0) * usd_per_1k_tokens
        call_cost = base_cost + token_cost

        projected_tokens = self.total_tokens + request_tokens
        projected_spend = self.total_spend_usd + call_cost

        if max_tokens is not None and projected_tokens > max_tokens:
            return (
                "Token budget cap exceeded (%d > %d max tokens)"
                % (projected_tokens, max_tokens),
                call_cost,
            )

        if max_spend_usd is not None and projected_spend > (max_spend_usd + 1e-12):
            return (
                "Spend cap exceeded ($%.4f > $%.4f max USD)"
                % (projected_spend, max_spend_usd),
                call_cost,
            )

        return None, call_cost

    def check_circuit_breaker(
        self,
        tool_name: str,
        args_hash: str,
        *,
        enabled: bool,
        max_identical_consecutive: int,
        max_ping_pong_cycles: int,
    ) -> Optional[str]:
        """Check whether calling (tool_name, args_hash) trips TG006."""
        if not enabled:
            return None

        sig = (tool_name, args_hash)
        # 1. Consecutive identical calls: if we already have (N-1) identical calls at tail,
        # this call is the Nth consecutive identical call -> trip!
        if max_identical_consecutive >= 2:
            streak = 1
            for prev in reversed(self.history):
                if prev == sig:
                    streak += 1
                else:
                    break
            if streak >= max_identical_consecutive:
                return (
                    "Identical retry loop detected: '%s' called %d times consecutively with identical arguments"
                    % (tool_name, streak)
                )

        # 2. Ping-pong cycle A -> B -> A -> B (with A != B)
        # max_ping_pong_cycles=2 means 4 calls total: A, B, A, B -> on the 4th call (B), trip!
        if max_ping_pong_cycles >= 2:
            needed = max_ping_pong_cycles * 2
            candidate = self.history[-(needed - 1):] + [sig]
            if len(candidate) == needed:
                a = candidate[0]
                b = candidate[1]
                if a != b and all(
                    candidate[i] == (a if i % 2 == 0 else b) for i in range(needed)
                ):
                    return (
                        "Ping-pong cycle detected: '%s' <-> '%s' repeated %d cycles"
                        % (a[0], b[0], max_ping_pong_cycles)
                    )

        return None

    def commit_call_request(
        self,
        tool_name: str,
        args_hash: str,
        request_tokens: int,
        call_cost_usd: float,
        *,
        now: Optional[float] = None,
    ) -> None:
        """Record an allowed call's counters, history, and request spend."""
        self.total_calls += 1
        self.per_tool_calls[tool_name] = self.per_tool_calls.get(tool_name, 0) + 1
        ts_now = time.monotonic() if now is None else now
        if self.rate_window_sec is not None and self.rate_window_sec > 0:
            # Keep only the sliding rate-limit window, so memory stays bounded.
            self.call_timestamps.append(ts_now)
            cutoff = ts_now - self.rate_window_sec
            while self.call_timestamps and self.call_timestamps[0] < cutoff:
                self.call_timestamps.popleft()
        self.total_tokens += request_tokens
        self.total_spend_usd += call_cost_usd
        self.history.append((tool_name, args_hash))
        if len(self.history) > 256:
            self.history = self.history[-256:]

    def commit_call_response(
        self,
        response_tokens: int,
        *,
        usd_per_1k_tokens: float,
    ) -> float:
        """Add response token & USD spend after upstream returns."""
        resp_cost = (response_tokens / 1000.0) * usd_per_1k_tokens
        self.total_tokens += response_tokens
        self.total_spend_usd += resp_cost
        return resp_cost
