"""Postgres-backed campaign/event store (§9 short/long-term memory).

Falls back to in-memory when Postgres is unreachable, matching the Phase 0
degradation pattern in deps.py.
"""

from __future__ import annotations

import os
from typing import Any, Optional

try:
    import psycopg2
    import psycopg2.extras
except ImportError:  # pragma: no cover - psycopg2 optional
    psycopg2 = None

from pkg.core.models import (
    AttackCampaign,
    RawEvent,
    DefenseAction,
    HoneypotActivity,
)
from . import CampaignStore, EventStore, MemoryStore


class PostgresStore(CampaignStore, EventStore):
    """Postgres-backed implementation of CampaignStore + EventStore.

    Tables (auto-created):
      korisec_campaigns, korisec_events, korisec_actions, korisec_honeypot
    """

    def __init__(self, dsn: Optional[str] = None) -> None:
        self._dsn = dsn or os.getenv("KORISEC_DB_DSN")
        self._conn = None
        self._fallback = MemoryStore()
        self._connected = False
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
            self._create_tables()
            self._connected = True
        except Exception:  # pragma: no cover - dev fallback
            self._connected = False
            self._conn = None

    def _create_tables(self) -> None:
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS korisec_campaigns (
                    campaign_id   TEXT PRIMARY KEY,
                    id            TEXT,
                    timestamp     TEXT,
                    source_agent  TEXT,
                    correlation_id TEXT,
                    tenant_id     TEXT,
                    confidence    DOUBLE PRECISION,
                    version       TEXT,
                    status        TEXT,
                    tactics       JSONB,
                    severity      TEXT,
                    first_seen    TEXT,
                    last_seen     TEXT,
                    summary       TEXT,
                    indicators    JSONB,
                    related_event_ids JSONB,
                    recommended_actions JSONB,
                    current_blocks JSONB,
                    human_approval_required BOOLEAN,
                    payload       JSONB,
                    updated_at    TIMESTAMPTZ DEFAULT NOW()
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS korisec_events (
                    id             TEXT PRIMARY KEY,
                    timestamp      TEXT,
                    source_agent   TEXT,
                    correlation_id TEXT,
                    tenant_id      TEXT,
                    confidence     DOUBLE PRECISION,
                    version        TEXT,
                    event_type     TEXT,
                    raw            JSONB,
                    normalized     JSONB,
                    payload        JSONB,
                    received_at    TIMESTAMPTZ DEFAULT NOW()
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS korisec_actions (
                    action_id    TEXT PRIMARY KEY,
                    id           TEXT,
                    timestamp    TEXT,
                    source_agent TEXT,
                    correlation_id TEXT,
                    tenant_id    TEXT,
                    confidence   DOUBLE PRECISION,
                    version      TEXT,
                    campaign_id  TEXT,
                    action_type  TEXT,
                    parameters   JSONB,
                    status       TEXT,
                    requires_human_approval BOOLEAN,
                    executed_at  TEXT,
                    result       JSONB,
                    payload      JSONB,
                    created_at   TIMESTAMPTZ DEFAULT NOW()
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS korisec_honeypot (
                    honeypot_session_id TEXT PRIMARY KEY,
                    id           TEXT,
                    timestamp    TEXT,
                    source_agent TEXT,
                    correlation_id TEXT,
                    tenant_id    TEXT,
                    confidence   DOUBLE PRECISION,
                    version      TEXT,
                    campaign_id  TEXT,
                    original_ip  TEXT,
                    actions_observed JSONB,
                    canary_triggered BOOLEAN,
                    notes        TEXT,
                    payload      JSONB,
                    created_at   TIMESTAMPTZ DEFAULT NOW()
                )
                """
            )

    # ------------------------------------------------------------------ #
    # CampaignStore
    # ------------------------------------------------------------------ #
    def save(self, campaign: AttackCampaign) -> str:
        if self._connected:
            try:
                self._upsert_campaign(campaign)
                return campaign.campaign_id
            except Exception:  # pragma: no cover - fallback
                self._connected = False
        return self._fallback.save(campaign)

    def get(self, campaign_id: str) -> Optional[AttackCampaign]:
        if self._connected:
            try:
                return self._get_campaign(campaign_id)
            except Exception:  # pragma: no cover - fallback
                self._connected = False
        return self._fallback.get(campaign_id)

    def list_active(self) -> list[AttackCampaign]:
        if self._connected:
            try:
                return self._list_active_campaigns()
            except Exception:  # pragma: no cover - fallback
                self._connected = False
        return self._fallback.list_active()

    def update_status(self, campaign_id: str, status: str) -> Optional[AttackCampaign]:
        if self._connected:
            try:
                return self._set_campaign_status(campaign_id, status)
            except Exception:  # pragma: no cover - fallback
                self._connected = False
        return self._fallback.update_status(campaign_id, status)

    # ------------------------------------------------------------------ #
    # EventStore
    # ------------------------------------------------------------------ #
    def append_event(self, event: RawEvent) -> str:
        if self._connected:
            try:
                self._insert_event(event)
                return event.id
            except Exception:  # pragma: no cover - fallback
                self._connected = False
        return self._fallback.append_event(event)

    def events_for_campaign(self, campaign_id: str, limit: int = 100) -> list[RawEvent]:
        if self._connected:
            try:
                return self._get_events_for_campaign(campaign_id, limit)
            except Exception:  # pragma: no cover - fallback
                self._connected = False
        return self._fallback.events_for_campaign(campaign_id, limit)

    def record_action(self, action: DefenseAction) -> str:
        if self._connected:
            try:
                self._insert_action(action)
                return action.action_id
            except Exception:  # pragma: no cover - fallback
                self._connected = False
        return self._fallback.record_action(action)

    def record_honeypot(self, activity: HoneypotActivity) -> str:
        if self._connected:
            try:
                self._insert_honeypot(activity)
                return activity.honeypot_session_id
            except Exception:  # pragma: no cover - fallback
                self._connected = False
        return self._fallback.record_honeypot(activity)

    # ------------------------------------------------------------------ #
    # Inspection helpers
    # ------------------------------------------------------------------ #
    def campaign_count(self) -> int:
        if self._connected:
            try:
                return self._count_campaigns()
            except Exception:  # pragma: no cover - fallback
                self._connected = False
        return self._fallback.campaign_count()

    def event_count(self) -> int:
        if self._connected:
            try:
                return self._count_events()
            except Exception:  # pragma: no cover - fallback
                self._connected = False
        return self._fallback.event_count()

    def clear(self) -> None:
        if self._connected:
            try:
                self._clear_all()
            except Exception:  # pragma: no cover - fallback
                self._connected = False
        self._fallback.clear()

    def close(self) -> None:
        if self._conn is not None:
            self._conn.close()
            self._conn = None

    # ------------------------------------------------------------------ #
    # Private SQL helpers
    # ------------------------------------------------------------------ #
    def _upsert_campaign(self, campaign: AttackCampaign) -> None:
        assert self._conn is not None
        payload = campaign.model_dump(mode="json", exclude_none=True)
        with self._conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO korisec_campaigns
                (campaign_id, id, timestamp, source_agent, correlation_id, tenant_id,
                 confidence, version, status, tactics, severity, first_seen, last_seen,
                 summary, indicators, related_event_ids, recommended_actions,
                 current_blocks, human_approval_required, payload)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT (campaign_id) DO UPDATE SET
                  id=EXCLUDED.id, timestamp=EXCLUDED.timestamp, status=EXCLUDED.status,
                  summary=EXCLUDED.summary, indicators=EXCLUDED.indicators,
                  human_approval_required=EXCLUDED.human_approval_required,
                  payload=EXCLUDED.payload, updated_at=NOW()
                """,
                (
                    campaign.campaign_id,
                    campaign.id,
                    campaign.timestamp,
                    campaign.source_agent,
                    campaign.correlation_id,
                    campaign.tenant_id,
                    campaign.confidence,
                    campaign.version,
                    campaign.status,
                    psycopg2.extras.Json(campaign.tactics),
                    campaign.severity,
                    campaign.first_seen,
                    campaign.last_seen,
                    campaign.summary,
                    psycopg2.extras.Json(campaign.indicators),
                    psycopg2.extras.Json(campaign.related_event_ids),
                    psycopg2.extras.Json(campaign.recommended_actions),
                    psycopg2.extras.Json(campaign.current_blocks),
                    campaign.human_approval_required,
                    psycopg2.extras.Json(payload),
                ),
            )

    def _get_campaign(self, campaign_id: str) -> Optional[AttackCampaign]:
        assert self._conn is not None
        with self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT payload FROM korisec_campaigns WHERE campaign_id=%s",
                (campaign_id,),
            )
            row = cur.fetchone()
            if row is None:
                return None
        return AttackCampaign(**row["payload"])

    def _list_active_campaigns(self) -> list[AttackCampaign]:
        assert self._conn is not None
        with self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT payload FROM korisec_campaigns WHERE status='active'"
            )
            return [AttackCampaign(**r["payload"]) for r in cur.fetchall()]

    def _set_campaign_status(
        self, campaign_id: str, status: str
    ) -> Optional[AttackCampaign]:
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute(
                "UPDATE korisec_campaigns SET status=%s, updated_at=NOW() "
                "WHERE campaign_id=%s",
                (status, campaign_id),
            )
        return self._get_campaign(campaign_id)

    def _insert_event(self, event: RawEvent) -> None:
        assert self._conn is not None
        payload = event.model_dump(mode="json", exclude_none=True)
        with self._conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO korisec_events
                (id, timestamp, source_agent, correlation_id, tenant_id, confidence,
                 version, event_type, raw, normalized, payload)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT (id) DO NOTHING
                """,
                (
                    event.id,
                    event.timestamp,
                    event.source_agent,
                    event.correlation_id,
                    event.tenant_id,
                    event.confidence,
                    event.version,
                    event.event_type,
                    psycopg2.extras.Json(event.raw),
                    psycopg2.extras.Json(event.normalized.model_dump(mode="json")),
                    psycopg2.extras.Json(payload),
                ),
            )

    def _get_events_for_campaign(
        self, campaign_id: str, limit: int
    ) -> list[RawEvent]:
        assert self._conn is not None
        with self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT payload FROM korisec_events "
                "WHERE correlation_id=%s ORDER BY received_at DESC LIMIT %s",
                (campaign_id, limit),
            )
            return [RawEvent(**r["payload"]) for r in cur.fetchall()]

    def _insert_action(self, action: DefenseAction) -> None:
        assert self._conn is not None
        payload = action.model_dump(mode="json", exclude_none=True)
        with self._conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO korisec_actions
                (action_id, id, timestamp, source_agent, correlation_id, tenant_id,
                 confidence, version, campaign_id, action_type, parameters, status,
                 requires_human_approval, executed_at, result, payload)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT (action_id) DO NOTHING
                """,
                (
                    action.action_id,
                    action.id,
                    action.timestamp,
                    action.source_agent,
                    action.correlation_id,
                    action.tenant_id,
                    action.confidence,
                    action.version,
                    action.campaign_id,
                    action.action_type,
                    psycopg2.extras.Json(action.parameters),
                    action.status,
                    action.requires_human_approval,
                    action.executed_at,
                    psycopg2.extras.Json(action.result),
                    psycopg2.extras.Json(payload),
                ),
            )

    def _insert_honeypot(self, activity: HoneypotActivity) -> None:
        assert self._conn is not None
        payload = activity.model_dump(mode="json", exclude_none=True)
        with self._conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO korisec_honeypot
                (honeypot_session_id, id, timestamp, source_agent, correlation_id,
                 tenant_id, confidence, version, campaign_id, original_ip,
                 actions_observed, canary_triggered, notes, payload)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT (honeypot_session_id) DO NOTHING
                """,
                (
                    activity.honeypot_session_id,
                    activity.id,
                    activity.timestamp,
                    activity.source_agent,
                    activity.correlation_id,
                    activity.tenant_id,
                    activity.confidence,
                    activity.version,
                    activity.campaign_id,
                    activity.original_ip,
                    psycopg2.extras.Json(activity.actions_observed),
                    activity.canary_triggered,
                    activity.notes,
                    psycopg2.extras.Json(payload),
                ),
            )

    def _count_campaigns(self) -> int:
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM korisec_campaigns")
            return cur.fetchone()[0]

    def _count_events(self) -> int:
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) FROM korisec_events")
            return cur.fetchone()[0]

    def _clear_all(self) -> None:
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute("TRUNCATE korisec_campaigns, korisec_events, "
                        "korisec_actions, korisec_honeypot")
