"""Tamper-evident structured audit logging."""

from __future__ import annotations

import hashlib
import json
import threading
import time
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional


@dataclass(frozen=True)
class AuditEvent:
    """Immutable, hash-chained audit event."""

    timestamp: float
    event_type: str
    actor: str
    resource: str
    action: str
    outcome: str
    details: Dict[str, Any] = field(default_factory=dict)
    prev_hash: str = ""
    event_hash: str = ""
    policy_hash: str = ""
    principal_id: str = ""
    args_sha256: str = ""
    trace_id: str = ""
    span_id: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return asdict(self)


class AuditLogger:
    """Thread-safe structured audit logger with optional JSONL persistence."""

    def __init__(
        self, log_path: Optional[Path] = None, max_memory_events: int = 1000
    ) -> None:
        self.log_path = Path(log_path) if log_path is not None else None
        self.max_memory_events = max_memory_events
        self._events: List[AuditEvent] = []
        self._last_hash: str = "GENESIS"
        if self.log_path is not None and self.log_path.exists():
            lines = [ln for ln in self.log_path.read_text(encoding="utf-8").splitlines() if ln.strip()]
            if lines:
                self._last_hash = json.loads(lines[-1]).get("event_hash", "GENESIS")
        self._lock = threading.Lock()

    @staticmethod
    def _compute_hash(payload: Dict[str, Any], prev_hash: str) -> str:
        canonical = json.dumps(
            {"payload": payload, "prev_hash": prev_hash},
            sort_keys=True,
            separators=(",", ":"),
        )
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    def record(
        self,
        event_type: str,
        actor: str,
        resource: str,
        action: str,
        outcome: str,
        details: Optional[Dict[str, Any]] = None,
        *,
        policy_hash: str = "",
        principal_id: str = "",
        args_sha256: str = "",
        trace_id: str = "",
        span_id: str = "",
    ) -> AuditEvent:
        """Record an audit event and append it to memory and optional JSONL sink."""
        with self._lock:
            ts = time.time()
            safe_details = dict(details) if details else {}
            payload = {
                "timestamp": ts,
                "event_type": event_type,
                "actor": actor or "anonymous",
                "resource": resource,
                "action": action,
                "outcome": outcome,
                "details": safe_details,
            }
            event_hash = self._compute_hash(payload, self._last_hash)
            event = AuditEvent(
                timestamp=ts,
                event_type=event_type,
                actor=payload["actor"],
                resource=resource,
                action=action,
                outcome=outcome,
                details=safe_details,
                prev_hash=self._last_hash,
                event_hash=event_hash,
                policy_hash=policy_hash,
                principal_id=principal_id,
                args_sha256=args_sha256,
                trace_id=trace_id,
                span_id=span_id,
            )
            self._last_hash = event_hash
            self._events.append(event)
            if len(self._events) > self.max_memory_events:
                self._events.pop(0)

            if self.log_path is not None:
                self.log_path.parent.mkdir(parents=True, exist_ok=True)
                with self.log_path.open("a", encoding="utf-8") as fh:
                    fh.write(json.dumps(event.to_dict(), sort_keys=True) + "\n")

            return event

    def events(self) -> List[AuditEvent]:
        """Return a snapshot of in-memory audit events."""
        with self._lock:
            return list(self._events)

    def verify_chain(self) -> bool:
        """Verify the cryptographic hash chain of in-memory events."""
        with self._lock:
            if not self._events:
                return True
            expected_prev = self._events[0].prev_hash
            for ev in self._events:
                if ev.prev_hash != expected_prev:
                    return False
                payload = {
                    "timestamp": ev.timestamp,
                    "event_type": ev.event_type,
                    "actor": ev.actor,
                    "resource": ev.resource,
                    "action": ev.action,
                    "outcome": ev.outcome,
                    "details": ev.details,
                }
                if self._compute_hash(payload, ev.prev_hash) != ev.event_hash:
                    return False
                expected_prev = ev.event_hash
            return True

    def verify_file(self, log_path: Optional[Path] = None) -> bool:
        """Verify the full cryptographic hash chain of a JSONL audit log on disk."""
        target = Path(log_path) if log_path is not None else self.log_path
        if target is None or not target.exists():
            return True
        expected_prev = "GENESIS"
        for raw_line in target.read_text(encoding="utf-8").splitlines():
            if not raw_line.strip():
                continue
            row = json.loads(raw_line)
            if row.get("prev_hash") != expected_prev:
                return False
            payload = {
                "timestamp": row["timestamp"],
                "event_type": row["event_type"],
                "actor": row["actor"],
                "resource": row["resource"],
                "action": row["action"],
                "outcome": row["outcome"],
                "details": row.get("details", {}),
            }
            if self._compute_hash(payload, row["prev_hash"]) != row.get("event_hash"):
                return False
            expected_prev = row["event_hash"]
        return True
