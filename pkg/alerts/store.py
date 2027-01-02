"""Tenant alert settings, inbox, and one-time approval tokens."""

from __future__ import annotations

import os
from typing import Any, Optional

try:
    import psycopg2
    import psycopg2.extras
except ImportError:  # pragma: no cover
    psycopg2 = None

from pkg.core.identifiers import new_uuid, now_iso
from pkg.llm.secrets import decrypt_api_key, encrypt_api_key

_STORE: Optional["AlertStore"] = None


class AlertStore:
    def __init__(self, dsn: Optional[str] = None) -> None:
        self._dsn = dsn or os.getenv("KORISEC_DB_DSN")
        self._conn = None
        if psycopg2 is not None and self._dsn:
            self._conn = psycopg2.connect(self._dsn)
            self._conn.autocommit = True
            self._create_tables()

    def _create_tables(self) -> None:
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS korisec_alert_settings (
                    tenant_id TEXT PRIMARY KEY,
                    email_enabled BOOLEAN NOT NULL DEFAULT TRUE,
                    slack_webhook TEXT,
                    webhook_url TEXT,
                    updated_at TIMESTAMPTZ DEFAULT NOW()
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS korisec_alerts (
                    alert_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    kind TEXT NOT NULL,
                    ref_id TEXT NOT NULL,
                    title TEXT NOT NULL,
                    body TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    read BOOLEAN NOT NULL DEFAULT FALSE
                )
                """
            )
            cur.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS korisec_alerts_dedupe
                ON korisec_alerts (tenant_id, kind, ref_id)
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS korisec_action_tokens (
                    nonce TEXT PRIMARY KEY,
                    action_id TEXT NOT NULL,
                    decision TEXT NOT NULL,
                    expires_at TEXT NOT NULL,
                    used BOOLEAN NOT NULL DEFAULT FALSE
                )
                """
            )

    def get_settings(self, tenant_id: str) -> dict[str, Any]:
        assert self._conn is not None
        with self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT * FROM korisec_alert_settings WHERE tenant_id=%s", (tenant_id,))
            row = cur.fetchone()
        if not row:
            return {
                "tenant_id": tenant_id,
                "email_enabled": True,
                "slack_configured": False,
                "webhook_configured": False,
            }
        slack = _decrypt(row.get("slack_webhook"))
        hook = _decrypt(row.get("webhook_url"))
        return {
            "tenant_id": tenant_id,
            "email_enabled": bool(row.get("email_enabled", True)),
            "slack_configured": bool(slack),
            "webhook_configured": bool(hook),
            "slack_webhook": slack,
            "webhook_url": hook,
        }

    def public_settings(self, tenant_id: str) -> dict[str, Any]:
        settings = self.get_settings(tenant_id)
        return {
            "email_enabled": settings["email_enabled"],
            "slack_configured": settings["slack_configured"],
            "webhook_configured": settings["webhook_configured"],
        }

    def save_settings(
        self,
        tenant_id: str,
        *,
        email_enabled: Optional[bool] = None,
        slack_webhook: Optional[str] = None,
        webhook_url: Optional[str] = None,
    ) -> dict[str, Any]:
        current = self.get_settings(tenant_id)
        email = current["email_enabled"] if email_enabled is None else bool(email_enabled)
        slack = current.get("slack_webhook") if slack_webhook is None else slack_webhook.strip()
        hook = current.get("webhook_url") if webhook_url is None else webhook_url.strip()
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO korisec_alert_settings (tenant_id, email_enabled, slack_webhook, webhook_url)
                VALUES (%s,%s,%s,%s)
                ON CONFLICT (tenant_id) DO UPDATE SET
                    email_enabled=EXCLUDED.email_enabled,
                    slack_webhook=EXCLUDED.slack_webhook,
                    webhook_url=EXCLUDED.webhook_url,
                    updated_at=NOW()
                """,
                (
                    tenant_id,
                    email,
                    encrypt_api_key(slack) if slack else None,
                    encrypt_api_key(hook) if hook else None,
                ),
            )
        return self.public_settings(tenant_id)

    def record_alert(self, tenant_id: str, kind: str, ref_id: str, title: str, body: str) -> Optional[dict[str, Any]]:
        alert_id = new_uuid()
        created = now_iso()
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO korisec_alerts (alert_id, tenant_id, kind, ref_id, title, body, created_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT (tenant_id, kind, ref_id) DO NOTHING
                """,
                (alert_id, tenant_id, kind, ref_id, title, body, created),
            )
            if cur.rowcount == 0:
                return None
        return {
            "alert_id": alert_id,
            "tenant_id": tenant_id,
            "kind": kind,
            "ref_id": ref_id,
            "title": title,
            "body": body,
            "created_at": created,
            "read": False,
        }

    def list_alerts(self, tenant_id: str, limit: int = 30) -> list[dict[str, Any]]:
        assert self._conn is not None
        with self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                SELECT alert_id, kind, ref_id, title, body, created_at, read
                FROM korisec_alerts WHERE tenant_id=%s
                ORDER BY created_at DESC LIMIT %s
                """,
                (tenant_id, limit),
            )
            return [dict(r) for r in cur.fetchall()]

    def mark_read(self, tenant_id: str) -> None:
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute("UPDATE korisec_alerts SET read=TRUE WHERE tenant_id=%s", (tenant_id,))

    def store_token(self, nonce: str, action_id: str, decision: str, expires_at: str) -> None:
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO korisec_action_tokens (nonce, action_id, decision, expires_at)
                VALUES (%s,%s,%s,%s)
                """,
                (nonce, action_id, decision, expires_at),
            )

    def consume_token(self, nonce: str, action_id: str, decision: str) -> bool:
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute(
                """
                UPDATE korisec_action_tokens
                SET used=TRUE
                WHERE nonce=%s AND action_id=%s AND decision=%s AND used=FALSE
                """,
                (nonce, action_id, decision),
            )
            return cur.rowcount == 1


def _decrypt(value: Optional[str]) -> Optional[str]:
    if not value:
        return None
    try:
        return decrypt_api_key(value)
    except Exception:
        return None


def get_alert_store() -> AlertStore:
    global _STORE
    if _STORE is None:
        _STORE = AlertStore()
    return _STORE
