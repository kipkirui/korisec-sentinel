"""Persisted LLM usage events and tenant counters (Postgres + memory fallback)."""

from __future__ import annotations

import json
import os
import time
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Optional

try:
    import psycopg2
    import psycopg2.extras
except ImportError:  # pragma: no cover
    psycopg2 = None

from pkg.core.identifiers import now_iso


@dataclass
class UsageEvent:
    tenant_id: str
    tokens_in: int = 0
    tokens_out: int = 0
    service: str = "unknown"
    action_id: str | None = None
    campaign_id: str | None = None
    correlation_id: str | None = None
    model: str | None = None
    provider: str = "korisec_hosted"
    event_type: str = "inference"  # inference | denied | authorize
    deny_reason: str | None = None
    reason_code: str | None = None
    meta: dict[str, Any] = field(default_factory=dict)
    recorded_at: float | None = None
    id: str | None = None


@dataclass
class TenantUsageState:
    tenant_id: str
    month: str = ""
    day: str = ""
    tokens_in: int = 0
    tokens_out: int = 0
    requests_month: int = 0
    requests_day: int = 0
    rpm_minute: int = 0
    rpm_count: int = 0
    blocked: bool = False
    block_reason: str = ""
    abuse_flags: list[str] = field(default_factory=list)


def _period_key(ts: float | None = None) -> str:
    t = time.gmtime(ts or time.time())
    return f"{t.tm_year:04d}-{t.tm_mon:02d}"


def _day_key(ts: float | None = None) -> str:
    t = time.gmtime(ts or time.time())
    return f"{t.tm_year:04d}-{t.tm_mon:02d}-{t.tm_mday:02d}"


class UsageStore(ABC):
    @abstractmethod
    def get_state(self, tenant_id: str) -> TenantUsageState:
        ...

    @abstractmethod
    def save_state(self, state: TenantUsageState) -> None:
        ...

    @abstractmethod
    def append_event(self, event: UsageEvent) -> dict[str, Any]:
        ...

    @abstractmethod
    def list_events(
        self,
        tenant_id: str,
        *,
        service: str | None = None,
        action_id: str | None = None,
        campaign_id: str | None = None,
        event_type: str | None = None,
        date_from: str | None = None,
        date_to: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        ...

    @abstractmethod
    def list_services(self, tenant_id: str, *, month: str | None = None) -> list[str]:
        ...

    @abstractmethod
    def top_consumers(
        self, tenant_id: str, *, month: str | None = None, limit: int = 10
    ) -> list[dict[str, Any]]:
        ...


class MemoryUsageStore(UsageStore):
    def __init__(self) -> None:
        self._states: dict[str, TenantUsageState] = {}
        self._events: list[dict[str, Any]] = []

    def get_state(self, tenant_id: str) -> TenantUsageState:
        now = time.time()
        month = _period_key(now)
        day = _day_key(now)
        row = self._states.get(tenant_id)
        if row is None or row.month != month:
            row = TenantUsageState(tenant_id=tenant_id, month=month, day=day)
            self._states[tenant_id] = row
        elif row.day != day:
            row.day = day
            row.requests_day = 0
        return row

    def save_state(self, state: TenantUsageState) -> None:
        self._states[state.tenant_id] = state

    def append_event(self, event: UsageEvent) -> dict[str, Any]:
        row = self._event_row(event)
        self._events.append(row)
        if len(self._events) > 10_000:
            self._events = self._events[-10_000:]
        return row

    def _event_row(self, event: UsageEvent) -> dict[str, Any]:
        ts = event.recorded_at or time.time()
        return {
            "id": event.id or str(uuid.uuid4()),
            "tenant_id": event.tenant_id,
            "recorded_at": ts,
            "recorded_at_iso": now_iso(),
            "service": event.service,
            "action_id": event.action_id,
            "campaign_id": event.campaign_id,
            "correlation_id": event.correlation_id,
            "model": event.model,
            "provider": event.provider,
            "tokens_in": event.tokens_in,
            "tokens_out": event.tokens_out,
            "tokens_total": event.tokens_in + event.tokens_out,
            "event_type": event.event_type,
            "deny_reason": event.deny_reason,
            "reason_code": event.reason_code,
            "meta": event.meta or {},
        }

    def list_events(
        self,
        tenant_id: str,
        *,
        service: str | None = None,
        action_id: str | None = None,
        campaign_id: str | None = None,
        event_type: str | None = None,
        date_from: str | None = None,
        date_to: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        rows = [e for e in self._events if e["tenant_id"] == tenant_id]
        rows = self._filter_rows(
            rows, service, action_id, campaign_id, event_type, date_from, date_to
        )
        rows.sort(key=lambda r: r["recorded_at"], reverse=True)
        total = len(rows)
        page = rows[offset : offset + limit]
        return {"total": total, "limit": limit, "offset": offset, "events": page}

    @staticmethod
    def _filter_rows(rows, service, action_id, campaign_id, event_type, date_from, date_to):
        out = []
        for r in rows:
            if service and r.get("service") != service:
                continue
            if action_id and r.get("action_id") != action_id:
                continue
            if campaign_id and r.get("campaign_id") != campaign_id:
                continue
            if event_type and r.get("event_type") != event_type:
                continue
            if date_from and r.get("recorded_at_iso", "") < date_from:
                continue
            if date_to and r.get("recorded_at_iso", "") > date_to:
                continue
            out.append(r)
        return out

    def list_services(self, tenant_id: str, *, month: str | None = None) -> list[str]:
        services = {
            e["service"]
            for e in self._events
            if e["tenant_id"] == tenant_id and e.get("service")
        }
        return sorted(services)

    def top_consumers(
        self, tenant_id: str, *, month: str | None = None, limit: int = 10
    ) -> list[dict[str, Any]]:
        agg: dict[str, int] = {}
        for e in self._events:
            if e["tenant_id"] != tenant_id or e.get("event_type") != "inference":
                continue
            key = e.get("action_id") or e.get("service") or "unknown"
            agg[key] = agg.get(key, 0) + int(e.get("tokens_total") or 0)
        ranked = sorted(agg.items(), key=lambda x: x[1], reverse=True)[:limit]
        return [{"key": k, "tokens_total": v} for k, v in ranked]


class PostgresUsageStore(UsageStore):
    def __init__(self, dsn: Optional[str] = None) -> None:
        self._dsn = dsn or os.getenv("KORISEC_DB_DSN")
        self._conn = None
        self._fallback = MemoryUsageStore()
        self._connected = False
        self._connect()

    def _connect(self) -> None:
        if psycopg2 is None or not self._dsn:
            return
        try:
            self._conn = psycopg2.connect(self._dsn)
            self._conn.autocommit = True
            self._create_tables()
            self._connected = True
        except Exception:  # pragma: no cover
            self._connected = False
            self._conn = None

    def _create_tables(self) -> None:
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS korisec_llm_usage_events (
                    id              TEXT PRIMARY KEY,
                    tenant_id       TEXT NOT NULL,
                    recorded_at     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    service         TEXT NOT NULL DEFAULT 'unknown',
                    action_id       TEXT,
                    campaign_id     TEXT,
                    correlation_id  TEXT,
                    model           TEXT,
                    provider        TEXT NOT NULL DEFAULT 'korisec_hosted',
                    tokens_in       INTEGER NOT NULL DEFAULT 0,
                    tokens_out      INTEGER NOT NULL DEFAULT 0,
                    event_type      TEXT NOT NULL DEFAULT 'inference',
                    deny_reason     TEXT,
                    reason_code     TEXT,
                    meta            JSONB DEFAULT '{}'::jsonb
                )
                """
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_llm_usage_tenant_time "
                "ON korisec_llm_usage_events(tenant_id, recorded_at DESC)"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_llm_usage_tenant_service "
                "ON korisec_llm_usage_events(tenant_id, service)"
            )
            cur.execute(
                "CREATE INDEX IF NOT EXISTS idx_llm_usage_action "
                "ON korisec_llm_usage_events(tenant_id, action_id)"
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS korisec_llm_usage_state (
                    tenant_id       TEXT PRIMARY KEY,
                    month_key       TEXT NOT NULL,
                    day_key         TEXT NOT NULL,
                    tokens_in       BIGINT NOT NULL DEFAULT 0,
                    tokens_out      BIGINT NOT NULL DEFAULT 0,
                    requests_month  INTEGER NOT NULL DEFAULT 0,
                    requests_day    INTEGER NOT NULL DEFAULT 0,
                    rpm_minute      BIGINT NOT NULL DEFAULT 0,
                    rpm_count       INTEGER NOT NULL DEFAULT 0,
                    blocked         BOOLEAN NOT NULL DEFAULT FALSE,
                    block_reason    TEXT,
                    abuse_flags     JSONB DEFAULT '[]'::jsonb,
                    updated_at      TIMESTAMPTZ DEFAULT NOW()
                )
                """
            )

    def _use_fallback(self) -> bool:
        return not self._connected

    def get_state(self, tenant_id: str) -> TenantUsageState:
        if self._use_fallback():
            return self._fallback.get_state(tenant_id)
        now = time.time()
        month = _period_key(now)
        day = _day_key(now)
        assert self._conn is not None
        with self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT * FROM korisec_llm_usage_state WHERE tenant_id = %s",
                (tenant_id,),
            )
            row = cur.fetchone()
        if not row or row["month_key"] != month:
            state = TenantUsageState(tenant_id=tenant_id, month=month, day=day)
            self.save_state(state)
            return state
        if row["day_key"] != day:
            row["requests_day"] = 0
            row["day_key"] = day
        flags = row.get("abuse_flags") or []
        if isinstance(flags, str):
            flags = json.loads(flags)
        return TenantUsageState(
            tenant_id=tenant_id,
            month=row["month_key"],
            day=row["day_key"],
            tokens_in=int(row["tokens_in"]),
            tokens_out=int(row["tokens_out"]),
            requests_month=int(row["requests_month"]),
            requests_day=int(row["requests_day"]),
            rpm_minute=int(row["rpm_minute"]),
            rpm_count=int(row["rpm_count"]),
            blocked=bool(row["blocked"]),
            block_reason=row.get("block_reason") or "",
            abuse_flags=list(flags),
        )

    def save_state(self, state: TenantUsageState) -> None:
        if self._use_fallback():
            self._fallback.save_state(state)
            return
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO korisec_llm_usage_state (
                    tenant_id, month_key, day_key, tokens_in, tokens_out,
                    requests_month, requests_day, rpm_minute, rpm_count,
                    blocked, block_reason, abuse_flags, updated_at
                ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb,NOW())
                ON CONFLICT (tenant_id) DO UPDATE SET
                    month_key = EXCLUDED.month_key,
                    day_key = EXCLUDED.day_key,
                    tokens_in = EXCLUDED.tokens_in,
                    tokens_out = EXCLUDED.tokens_out,
                    requests_month = EXCLUDED.requests_month,
                    requests_day = EXCLUDED.requests_day,
                    rpm_minute = EXCLUDED.rpm_minute,
                    rpm_count = EXCLUDED.rpm_count,
                    blocked = EXCLUDED.blocked,
                    block_reason = EXCLUDED.block_reason,
                    abuse_flags = EXCLUDED.abuse_flags,
                    updated_at = NOW()
                """,
                (
                    state.tenant_id,
                    state.month,
                    state.day,
                    state.tokens_in,
                    state.tokens_out,
                    state.requests_month,
                    state.requests_day,
                    state.rpm_minute,
                    state.rpm_count,
                    state.blocked,
                    state.block_reason or None,
                    json.dumps(state.abuse_flags),
                ),
            )

    def append_event(self, event: UsageEvent) -> dict[str, Any]:
        if self._use_fallback():
            return self._fallback.append_event(event)
        event_id = event.id or str(uuid.uuid4())
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO korisec_llm_usage_events (
                    id, tenant_id, service, action_id, campaign_id, correlation_id,
                    model, provider, tokens_in, tokens_out, event_type,
                    deny_reason, reason_code, meta
                ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s::jsonb)
                RETURNING id, recorded_at
                """,
                (
                    event_id,
                    event.tenant_id,
                    event.service,
                    event.action_id,
                    event.campaign_id,
                    event.correlation_id,
                    event.model,
                    event.provider,
                    event.tokens_in,
                    event.tokens_out,
                    event.event_type,
                    event.deny_reason,
                    event.reason_code,
                    json.dumps(event.meta or {}),
                ),
            )
            row = cur.fetchone()
        recorded_at = row[1]
        return {
            "id": event_id,
            "tenant_id": event.tenant_id,
            "recorded_at": recorded_at.timestamp() if hasattr(recorded_at, "timestamp") else time.time(),
            "recorded_at_iso": recorded_at.isoformat() if hasattr(recorded_at, "isoformat") else now_iso(),
            "service": event.service,
            "action_id": event.action_id,
            "campaign_id": event.campaign_id,
            "correlation_id": event.correlation_id,
            "model": event.model,
            "provider": event.provider,
            "tokens_in": event.tokens_in,
            "tokens_out": event.tokens_out,
            "tokens_total": event.tokens_in + event.tokens_out,
            "event_type": event.event_type,
            "deny_reason": event.deny_reason,
            "reason_code": event.reason_code,
            "meta": event.meta or {},
        }

    def list_events(
        self,
        tenant_id: str,
        *,
        service: str | None = None,
        action_id: str | None = None,
        campaign_id: str | None = None,
        event_type: str | None = None,
        date_from: str | None = None,
        date_to: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        if self._use_fallback():
            return self._fallback.list_events(
                tenant_id,
                service=service,
                action_id=action_id,
                campaign_id=campaign_id,
                event_type=event_type,
                date_from=date_from,
                date_to=date_to,
                limit=limit,
                offset=offset,
            )
        clauses = ["tenant_id = %s"]
        params: list[Any] = [tenant_id]
        if service:
            clauses.append("service = %s")
            params.append(service)
        if action_id:
            clauses.append("action_id = %s")
            params.append(action_id)
        if campaign_id:
            clauses.append("campaign_id = %s")
            params.append(campaign_id)
        if event_type:
            clauses.append("event_type = %s")
            params.append(event_type)
        if date_from:
            clauses.append("recorded_at >= %s::timestamptz")
            params.append(date_from)
        if date_to:
            clauses.append("recorded_at <= %s::timestamptz")
            params.append(date_to)
        where = " AND ".join(clauses)
        assert self._conn is not None
        with self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(f"SELECT COUNT(*) AS c FROM korisec_llm_usage_events WHERE {where}", params)
            total = int(cur.fetchone()["c"])
            cur.execute(
                f"""
                SELECT id, tenant_id, recorded_at, service, action_id, campaign_id,
                       correlation_id, model, provider, tokens_in, tokens_out,
                       event_type, deny_reason, reason_code, meta
                FROM korisec_llm_usage_events
                WHERE {where}
                ORDER BY recorded_at DESC
                LIMIT %s OFFSET %s
                """,
                [*params, limit, offset],
            )
            rows = cur.fetchall()
        events = []
        for r in rows:
            rec = r["recorded_at"]
            events.append(
                {
                    "id": r["id"],
                    "tenant_id": r["tenant_id"],
                    "recorded_at": rec.timestamp() if hasattr(rec, "timestamp") else None,
                    "recorded_at_iso": rec.isoformat() if hasattr(rec, "isoformat") else None,
                    "service": r["service"],
                    "action_id": r["action_id"],
                    "campaign_id": r["campaign_id"],
                    "correlation_id": r["correlation_id"],
                    "model": r["model"],
                    "provider": r["provider"],
                    "tokens_in": r["tokens_in"],
                    "tokens_out": r["tokens_out"],
                    "tokens_total": int(r["tokens_in"]) + int(r["tokens_out"]),
                    "event_type": r["event_type"],
                    "deny_reason": r["deny_reason"],
                    "reason_code": r["reason_code"],
                    "meta": r["meta"] or {},
                }
            )
        return {"total": total, "limit": limit, "offset": offset, "events": events}

    def list_services(self, tenant_id: str, *, month: str | None = None) -> list[str]:
        if self._use_fallback():
            return self._fallback.list_services(tenant_id, month=month)
        assert self._conn is not None
        clauses = ["tenant_id = %s"]
        params: list[Any] = [tenant_id]
        if month:
            clauses.append("to_char(recorded_at AT TIME ZONE 'UTC', 'YYYY-MM') = %s")
            params.append(month)
        where = " AND ".join(clauses)
        with self._conn.cursor() as cur:
            cur.execute(
                f"SELECT DISTINCT service FROM korisec_llm_usage_events WHERE {where} ORDER BY 1",
                params,
            )
            return [r[0] for r in cur.fetchall() if r[0]]

    def top_consumers(
        self, tenant_id: str, *, month: str | None = None, limit: int = 10
    ) -> list[dict[str, Any]]:
        if self._use_fallback():
            return self._fallback.top_consumers(tenant_id, month=month, limit=limit)
        assert self._conn is not None
        clauses = ["tenant_id = %s", "event_type = 'inference'"]
        params: list[Any] = [tenant_id]
        if month:
            clauses.append("to_char(recorded_at AT TIME ZONE 'UTC', 'YYYY-MM') = %s")
            params.append(month)
        where = " AND ".join(clauses)
        with self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                f"""
                SELECT COALESCE(action_id, service, 'unknown') AS key,
                       SUM(tokens_in + tokens_out) AS tokens_total
                FROM korisec_llm_usage_events
                WHERE {where}
                GROUP BY 1
                ORDER BY tokens_total DESC
                LIMIT %s
                """,
                [*params, limit],
            )
            return [dict(r) for r in cur.fetchall()]


def usage_store_from_env() -> UsageStore:
    dsn = os.getenv("KORISEC_DB_DSN")
    if dsn and psycopg2 is not None:
        store = PostgresUsageStore(dsn=dsn)
        if store._connected:
            return store
    return MemoryUsageStore()


__all__ = [
    "UsageStore",
    "UsageEvent",
    "TenantUsageState",
    "MemoryUsageStore",
    "PostgresUsageStore",
    "usage_store_from_env",
]