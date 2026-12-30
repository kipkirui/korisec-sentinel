"""Append-only audit writer (§16 observability & audit, §21.3 tampering).

Every KoriSec decision, model route, and side effect is recorded in an
append-only audit store. Entries can be hash-chained for tamper evidence
and exported as NDJSON for SIEM forwarding (§20.9).

Phase 0: in-memory append-only store. Phase 1: Postgres/WORM backend.
"""

from __future__ import annotations

import hashlib
import json
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class AuditEntry:
    """A single immutable audit entry."""

    id: str
    timestamp: str
    correlation_id: str
    actor: str                 # agent role, operator, or system
    action: str                # e.g. "ip_block", "fight_mode.activated"
    target: str                # campaign_id, action_id, or resource
    result: str                # "approved", "denied", "executed", "failed", …
    details: dict[str, Any] = field(default_factory=dict)
    previous_hash: Optional[str] = None
    hash: Optional[str] = None

    def compute_hash(self) -> str:
        """SHA-256 over the entry's content, chained to the previous hash."""
        payload = {
            "id": self.id,
            "timestamp": self.timestamp,
            "correlation_id": self.correlation_id,
            "actor": self.actor,
            "action": self.action,
            "target": self.target,
            "result": self.result,
            "details": self.details,
            "previous_hash": self.previous_hash,
        }
        canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


class AuditWriter(ABC):
    """Append-only audit store interface."""

    @abstractmethod
    def write(self, entry: AuditEntry) -> str:
        ...

    @abstractmethod
    def export_ndjson(self, limit: int = 10000) -> str:
        ...


class MemoryAuditWriter(AuditWriter):
    """In-memory append-only audit store (Phase 0 / dev)."""

    def __init__(self) -> None:
        self._entries: list[AuditEntry] = []
        self._previous_hash: Optional[str] = None

    def write(self, entry: AuditEntry) -> str:
        entry.previous_hash = self._previous_hash
        entry.hash = entry.compute_hash()
        self._entries.append(entry)
        self._previous_hash = entry.hash
        return entry.id

    def export_ndjson(self, limit: int = 10000) -> str:
        lines = []
        for entry in self._entries[-limit:]:
            obj = {
                "id": entry.id,
                "timestamp": entry.timestamp,
                "correlation_id": entry.correlation_id,
                "actor": entry.actor,
                "action": entry.action,
                "target": entry.target,
                "result": entry.result,
                "details": entry.details,
                "hash": entry.hash,
                "previous_hash": entry.previous_hash,
            }
            lines.append(json.dumps(obj, separators=(",", ":")))
        return "\n".join(lines) + ("\n" if lines else "")

    def entry_count(self) -> int:
        return len(self._entries)

    def verify_chain(self) -> bool:
        """Verify the hash chain integrity (tamper evidence)."""
        previous: Optional[str] = None
        for entry in self._entries:
            if entry.previous_hash != previous:
                return False
            expected = entry.compute_hash()
            if entry.hash != expected:
                return False
            previous = entry.hash
        return True


__all__ = ["AuditEntry", "AuditWriter", "MemoryAuditWriter"]
