"""Postgres-backed append-only audit writer (§16 observability & audit).

Falls back to in-memory when Postgres is unreachable.
"""

from __future__ import annotations

import os
from typing import Optional

try:
    import psycopg2
    import psycopg2.extras
except ImportError:  # pragma: no cover - psycopg2 optional
    psycopg2 = None

from pkg.core.identifiers import new_uuid, now_iso
from . import AuditEntry, AuditWriter, MemoryAuditWriter


class PostgresAuditWriter(AuditWriter):
    """Append-only audit store backed by Postgres with hash-chain integrity.

    Table: korisec_audit
    """

    def __init__(self, dsn: Optional[str] = None) -> None:
        self._dsn = dsn or os.getenv("KORISEC_DB_DSN")
        self._conn = None
        self._fallback = MemoryAuditWriter()
        self._connected = False
        self._last_hash: Optional[str] = None
        self._connect()

    # ------------------------------------------------------------------ #
    # Connection
    # ------------------------------------------------------------------ #
    def _connect(self) -> None:
        if psycopg2 is None or not self._dsn:
            self._connected = False
            return
        try:
            self._conn = psycopg2.connect(self._dsn)
            self._conn.autocommit = True
            self._create_table()
            self._recover_chain()
            self._connected = True
        except Exception:  # pragma: no cover - dev fallback
            self._connected = False
            self._conn = None

    def _create_table(self) -> None:
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS korisec_audit (
                    id             TEXT PRIMARY KEY,
                    timestamp      TEXT NOT NULL,
                    correlation_id TEXT NOT NULL,
                    actor          TEXT NOT NULL,
                    action         TEXT NOT NULL,
                    target         TEXT NOT NULL,
                    result         TEXT NOT NULL,
                    details        JSONB,
                    hash           TEXT NOT NULL,
                    previous_hash  TEXT,
                    created_at     TIMESTAMPTZ DEFAULT NOW()
                )
                """
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_correlation "
                "ON korisec_audit(correlation_id)"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_action "
                "ON korisec_audit(action)"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_audit_created "
                "ON korisec_audit(created_at DESC)"
            )

    def _recover_chain(self) -> None:
        """Rebuild the last hash from the chain head after restart."""
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute(
                "SELECT hash FROM korisec_audit ORDER BY created_at DESC LIMIT 1"
            )
            row = cur.fetchone()
            self._last_hash = row[0] if row else None

    # ------------------------------------------------------------------ #
    # AuditWriter
    # ------------------------------------------------------------------ #
    def write(self, entry: AuditEntry) -> str:
        if self._connected:
            try:
                return self._write_entry(entry)
            except Exception:  # pragma: no cover - fallback
                self._connected = False
        return self._fallback.write(entry)

    def export_ndjson(self, limit: int = 10000) -> str:
        if self._connected:
            try:
                return self._export_ndjson(limit)
            except Exception:  # pragma: no cover - fallback
                self._connected = False
        return self._fallback.export_ndjson(limit)

    def entry_count(self) -> int:
        if self._connected:
            try:
                return self._count_entries()
            except Exception:  # pragma: no cover - fallback
                self._connected = False
        return self._fallback.entry_count()

    def verify_chain(self) -> bool:
        if self._connected:
            try:
                return self._verify_chain()
            except Exception:  # pragma: no cover - fallback
                self._connected = False
        return self._fallback.verify_chain()

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    # ------------------------------------------------------------------ #
    # Private helpers
    # ------------------------------------------------------------------ #
    def _write_entry(self, entry: AuditEntry) -> str:
        assert self._conn is not None
        entry.previous_hash = self._last_hash
        entry.hash = entry.compute_hash()

        with self._conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO korisec_audit
                (id, timestamp, correlation_id, actor, action, target, result,
                 details, hash, previous_hash)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                """,
                (
                    entry.id,
                    entry.timestamp,
                    entry.correlation_id,
                    entry.actor,
                    entry.action,
                    entry.target,
                    entry.result,
                    psycopg2.extras.Json(entry.details),
                    entry.hash,
                    entry.previous_hash,
                ),
            )

        self._last_hash = entry.hash
        return entry.id

    def _export_ndjson(self, limit: int) -> str:
        assert self._conn is not None
        lines = []
        with self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT * FROM korisec_audit ORDER BY created_at DESC LIMIT %s",
                (limit,),
            )
            for row in cur.fetchall():
                obj = {
                    "id": row["id"],
                    "timestamp": row["timestamp"],
                    "correlation_id": row["correlation_id"],
                    "actor": row["actor"],
                    "action": row["action"],
                    "target": row["target"],
                    "result": row["result"],
                    "details": row["details"] or {},
                    "hash": row["hash"],
                    "previous_hash": row["previous_hash"],
                }
                import json

                lines.append(json.dumps(obj, separators=(",", ":")))
        # Return newest-first order reversed to chronological for export.
        lines.reverse()
        return "\n".join(lines) + ("\n" if lines else "")

    def _count_entries(self) -> int:
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM korisec_audit")
            return cur.fetchone()[0]

    def _verify_chain(self) -> bool:
        assert self._conn is not None
        previous: Optional[str] = None
        with self._conn.cursor() as cur:
            cur.execute(
                "SELECT id, timestamp, correlation_id, actor, action, target, "
                "result, details, hash, previous_hash "
                "FROM korisec_audit ORDER BY created_at ASC"
            )
            for row in cur.fetchall():
                if row["previous_hash"] != previous:
                    return False
                entry = AuditEntry(
                    id=row["id"],
                    timestamp=row["timestamp"],
                    correlation_id=row["correlation_id"],
                    actor=row["actor"],
                    action=row["action"],
                    target=row["target"],
                    result=row["result"],
                    details=row["details"] or {},
                    previous_hash=row["previous_hash"],
                )
                if entry.hash != row["hash"]:
                    return False
                previous = row["hash"]
        return True
