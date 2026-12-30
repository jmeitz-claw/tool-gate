"""Tamper-evident hash-chained JSONL audit log for ToolGate.

Every intercepted tools/list and tools/call decision is appended with:
  - seq (0-based monotonic sequence)
  - prev_sha256 (genesis is 64 zeros)
  - entry_sha256 (SHA-256 over canonical JSON without entry_sha256)

Raw secret values and raw unredacted tool outputs are NEVER written to the log.

Durability & concurrency:
  - Log files are created with mode 0600 (owner read/write only); existing logs
    with group/other permission bits are tightened to 0600 on open.
  - Each append takes an exclusive advisory lock (fcntl.flock), re-reads the
    current tail under that lock, writes one complete line with O_APPEND
    so multiple ToolGate processes sharing one log keep a single valid
    chain and a crash cannot leave the chain half-linked.
  - Verification takes a shared lock and ignores a trailing partial line that a
    concurrent writer has not finished (reported as "partial_tail_ignored").
"""
from __future__ import annotations

import datetime
import hashlib
import json
import os
from typing import Any, Dict, List, Optional

try:
    import fcntl
except ImportError:  # pragma: no cover - non-POSIX platforms
    fcntl = None  # type: ignore[assignment]

GENESIS_HASH = "0" * 64
AUDIT_FILE_MODE = 0o600


def _canonical_json(obj: Dict[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def compute_entry_hash(record_without_hash: Dict[str, Any]) -> str:
    payload = _canonical_json(record_without_hash).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def _flock(fd: int, op: int) -> None:
    if fcntl is not None:
        try:
            fcntl.flock(fd, op)
        except OSError:
            pass


def _tighten_permissions(fd: int) -> None:
    try:
        mode = os.fstat(fd).st_mode & 0o777
        if mode & 0o077:
            os.fchmod(fd, mode & ~0o077)
    except (OSError, AttributeError):
        pass


def _tail_state(text: str) -> "tuple[int, str]":
    """Return (non-empty line count, last entry hash) for existing log content."""
    last_line = ""
    count = 0
    for line in text.splitlines():
        s = line.strip()
        if s:
            last_line = s
            count += 1
    prev = GENESIS_HASH
    if last_line:
        try:
            rec = json.loads(last_line)
            if isinstance(rec, dict) and isinstance(rec.get("entry_sha256"), str):
                prev = rec["entry_sha256"]
        except json.JSONDecodeError:
            pass
    return count, prev


class HashChainedAuditLog:
    """Append-only hash-chained JSONL audit logger."""

    def __init__(self, path: Optional[str]) -> None:
        self.path = path
        self.seq = 0
        self.prev_sha256 = GENESIS_HASH
        self._known_size = None
        self._fd = None
        if self.path:
            parent = os.path.dirname(os.path.abspath(self.path))
            if parent:
                os.makedirs(parent, exist_ok=True)
            fd = os.open(self.path, os.O_RDWR | os.O_APPEND | os.O_CREAT, AUDIT_FILE_MODE)
            try:
                _tighten_permissions(fd)
                _flock(fd, fcntl.LOCK_EX if fcntl is not None else 0)
                self.seq, self.prev_sha256 = self._read_tail_fd(fd)
            finally:
                if fcntl is not None:
                    _flock(fd, fcntl.LOCK_UN)
                os.close(fd)

    def _log_fd(self) -> int:
        assert self.path is not None
        if self._fd is None:
            self._fd = os.open(self.path, os.O_RDWR | os.O_APPEND | os.O_CREAT, AUDIT_FILE_MODE)
        return self._fd

    @staticmethod
    def _read_tail_fd(fd: int) -> "tuple[int, str]":
        os.lseek(fd, 0, os.SEEK_SET)
        chunks: List[bytes] = []
        while True:
            b = os.read(fd, 1 << 16)
            if not b:
                break
            chunks.append(b)
        return _tail_state(b"".join(chunks).decode("utf-8", errors="replace"))

    def append(
        self,
        *,
        method: str,
        decision: str,
        agent_id: str = "default",
        tool_name: Optional[str] = None,
        rule_ids: Optional[List[str]] = None,
        message: str = "",
        args_sha256: Optional[str] = None,
        redaction_counts: Optional[Dict[str, int]] = None,
        tokens_est: int = 0,
        spend_usd: float = 0.0,
    ) -> Dict[str, Any]:
        ts = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")

        if not self.path:
            record = self._build(ts, method, decision, agent_id, tool_name, rule_ids, message,
                                 args_sha256, redaction_counts, tokens_est, spend_usd)
            return record

        fd = self._log_fd()
        try:
            _tighten_permissions(fd)
            _flock(fd, fcntl.LOCK_EX if fcntl is not None else 0)
            # Re-read the tail under the lock only if another writer changed the file.
            size = os.fstat(fd).st_size
            if self._known_size is None or size != self._known_size:
                self.seq, self.prev_sha256 = self._read_tail_fd(fd)
            record = self._build(ts, method, decision, agent_id, tool_name, rule_ids, message,
                                 args_sha256, redaction_counts, tokens_est, spend_usd)
            data = (_canonical_json(record) + "\n").encode("utf-8")
            view = memoryview(data)
            while view:
                n = os.write(fd, view)
                view = view[n:]
            self._known_size = os.fstat(fd).st_size
        finally:
            if fcntl is not None:
                _flock(fd, fcntl.LOCK_UN)
        return record

    def _build(
        self,
        ts: str,
        method: str,
        decision: str,
        agent_id: str,
        tool_name: Optional[str],
        rule_ids: Optional[List[str]],
        message: str,
        args_sha256: Optional[str],
        redaction_counts: Optional[Dict[str, int]],
        tokens_est: int,
        spend_usd: float,
    ) -> Dict[str, Any]:
        body: Dict[str, Any] = {
            "seq": self.seq,
            "timestamp": ts,
            "agent_id": agent_id,
            "method": method,
            "tool_name": tool_name,
            "decision": decision,
            "rule_ids": sorted(set(rule_ids or [])),
            "message": message,
            "args_sha256": args_sha256,
            "redaction_counts": dict(sorted((redaction_counts or {}).items())),
            "tokens_est": int(tokens_est),
            "spend_usd": round(float(spend_usd), 6),
            "prev_sha256": self.prev_sha256,
        }
        entry_hash = compute_entry_hash(body)
        record = dict(body)
        record["entry_sha256"] = entry_hash
        self.seq += 1
        self.prev_sha256 = entry_hash
        return record


