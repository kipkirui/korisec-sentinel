"""Postgres-backed protected sites, watcher tokens, and edge blocks."""

from __future__ import annotations

import hashlib
import hmac
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any, Optional

try:
    import psycopg2
    import psycopg2.extras
except ImportError:  # pragma: no cover
    psycopg2 = None

from pkg.core.identifiers import new_uuid, now_iso
from pkg.llm.secrets import decrypt_api_key, encrypt_api_key

_STORE: Optional["SiteStore"] = None


def _hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def new_site_token() -> str:
    return "ksec_site_" + secrets.token_urlsafe(32)


class SiteStore:
    def __init__(self, dsn: Optional[str] = None) -> None:
        self._dsn = dsn or os.getenv("KORISEC_DB_DSN")
        self._conn = None
        self._connect()

    def _connect(self) -> None:
        if psycopg2 is None or not self._dsn:
            return
        self._conn = psycopg2.connect(self._dsn)
        self._conn.autocommit = True
        self._create_tables()

    def _create_tables(self) -> None:
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS korisec_sites (
                    site_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    name TEXT NOT NULL,
                    hostname TEXT NOT NULL,
                    origin_url TEXT NOT NULL,
                    mode TEXT NOT NULL DEFAULT 'protect',
                    attach TEXT NOT NULL DEFAULT 'watcher',
                    token_hash TEXT NOT NULL,
                    challenge_secret TEXT NOT NULL,
                    cloudflare_zone_id TEXT,
                    cloudflare_token TEXT,
                    watcher_status TEXT NOT NULL DEFAULT 'pending',
                    last_seen TEXT,
                    created_at TIMESTAMPTZ DEFAULT NOW(),
                    updated_at TIMESTAMPTZ DEFAULT NOW()
                )
                """
            )
            cur.execute(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS korisec_sites_host_uidx
                ON korisec_sites (hostname)
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS korisec_site_blocks (
                    site_id TEXT NOT NULL,
                    ip TEXT NOT NULL,
                    reason TEXT,
                    created_at TIMESTAMPTZ DEFAULT NOW(),
                    PRIMARY KEY (site_id, ip)
                )
                """
            )
            for stmt in (
                "ALTER TABLE korisec_sites ADD COLUMN IF NOT EXISTS auto_escalate BOOLEAN NOT NULL DEFAULT TRUE",
                "ALTER TABLE korisec_sites ADD COLUMN IF NOT EXISTS baseline_mode TEXT NOT NULL DEFAULT 'protect'",
                "ALTER TABLE korisec_sites ADD COLUMN IF NOT EXISTS auto_escalated BOOLEAN NOT NULL DEFAULT FALSE",
                "ALTER TABLE korisec_sites ADD COLUMN IF NOT EXISTS last_attack_at TEXT",
                "ALTER TABLE korisec_sites ADD COLUMN IF NOT EXISTS rate_limit_per_min INTEGER NOT NULL DEFAULT 60",
                "ALTER TABLE korisec_sites ADD COLUMN IF NOT EXISTS auth_rate_limit_per_min INTEGER NOT NULL DEFAULT 12",
                "ALTER TABLE korisec_sites ADD COLUMN IF NOT EXISTS challenge_scope TEXT NOT NULL DEFAULT 'probes'",
                "ALTER TABLE korisec_sites ADD COLUMN IF NOT EXISTS verify_token TEXT",
                "ALTER TABLE korisec_sites ADD COLUMN IF NOT EXISTS verified BOOLEAN NOT NULL DEFAULT FALSE",
                "ALTER TABLE korisec_sites ADD COLUMN IF NOT EXISTS verified_at TEXT",
                "ALTER TABLE korisec_sites ADD COLUMN IF NOT EXISTS inventory_json TEXT",
                "ALTER TABLE korisec_sites ADD COLUMN IF NOT EXISTS inventory_at TEXT",
            ):
                cur.execute(stmt)
            cur.execute(
                """
                UPDATE korisec_sites
                SET verified=TRUE, verified_at=COALESCE(verified_at, NOW()::text)
                WHERE hostname LIKE '%.local' OR hostname IN ('localhost', '127.0.0.1')
                """
            )
            cur.execute(
                """
                UPDATE korisec_sites
                SET verify_token=COALESCE(verify_token, md5(site_id || challenge_secret))
                WHERE verify_token IS NULL
                """
            )

    def create_site(
        self,
        *,
        tenant_id: str,
        name: str,
        hostname: str,
        origin_url: str,
        mode: str = "protect",
        attach: str = "watcher",
    ) -> dict[str, Any]:
        token = new_site_token()
        site_id = new_uuid()
        challenge_secret = secrets.token_urlsafe(24)
        verify_token = secrets.token_urlsafe(18)
        host = hostname.strip().lower()
        lab = host.endswith(".local") or host in {"localhost", "127.0.0.1"}
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO korisec_sites
                (site_id, tenant_id, name, hostname, origin_url, mode, attach,
                 token_hash, challenge_secret, baseline_mode, verify_token, verified, verified_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                """,
                (
                    site_id,
                    tenant_id,
                    name.strip(),
                    host,
                    origin_url.strip().rstrip("/"),
                    mode,
                    attach,
                    _hash_token(token),
                    challenge_secret,
                    mode if mode != "under_attack" else "protect",
                    verify_token,
                    lab,
                    now_iso() if lab else None,
                ),
            )
        site = self.get_site(site_id)
        assert site is not None
        site["ingest_token"] = token
        return site

    def list_sites(self, tenant_id: Optional[str] = None) -> list[dict[str, Any]]:
        assert self._conn is not None
        with self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            if tenant_id:
                cur.execute(
                    "SELECT * FROM korisec_sites WHERE tenant_id=%s ORDER BY created_at DESC",
                    (tenant_id,),
                )
            else:
                cur.execute("SELECT * FROM korisec_sites ORDER BY created_at DESC")
            return [self._public(dict(r), include_secrets=False) for r in cur.fetchall()]

    def get_site(self, site_id: str) -> Optional[dict[str, Any]]:
        row = self._get_row(site_id)
        return self._public(row, include_secrets=True) if row else None

    def get_by_hostname(self, hostname: str) -> Optional[dict[str, Any]]:
        assert self._conn is not None
        host = hostname.split(":")[0].strip().lower()
        with self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT * FROM korisec_sites WHERE hostname=%s", (host,))
            row = cur.fetchone()
        return self._public(dict(row), include_secrets=True) if row else None

    def lookup_token(self, token: str) -> Optional[dict[str, Any]]:
        if not token:
            return None
        assert self._conn is not None
        digest = _hash_token(token)
        with self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT * FROM korisec_sites WHERE token_hash=%s", (digest,))
            row = cur.fetchone()
        if not row:
            return None
        if not hmac.compare_digest(row["token_hash"], digest):
            return None
        return self._public(dict(row), include_secrets=True)

    def rotate_token(self, site_id: str) -> Optional[str]:
        token = new_site_token()
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute(
                "UPDATE korisec_sites SET token_hash=%s, updated_at=NOW() WHERE site_id=%s",
                (_hash_token(token), site_id),
            )
            if cur.rowcount == 0:
                return None
        return token

    def update_site(self, site_id: str, **fields: Any) -> Optional[dict[str, Any]]:
        allowed = {
            "name",
            "hostname",
            "origin_url",
            "mode",
            "attach",
            "watcher_status",
            "last_seen",
            "cloudflare_zone_id",
            "cloudflare_token",
            "auto_escalate",
            "baseline_mode",
            "auto_escalated",
            "last_attack_at",
            "rate_limit_per_min",
            "auth_rate_limit_per_min",
            "challenge_scope",
            "verify_token",
            "verified",
            "verified_at",
            "inventory_json",
            "inventory_at",
        }
        sets = []
        values: list[Any] = []
        for key, value in fields.items():
            if key not in allowed:
                continue
            if key == "cloudflare_token" and value:
                value = encrypt_api_key(str(value))
            if key == "hostname" and value:
                value = str(value).strip().lower()
            if key == "name" and value:
                value = str(value).strip()
            if key == "origin_url" and value:
                value = str(value).strip().rstrip("/")
            sets.append(f"{key}=%s")
            values.append(value)
        if not sets:
            return self.get_site(site_id)
        values.append(site_id)
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute(
                f"UPDATE korisec_sites SET {', '.join(sets)}, updated_at=NOW() WHERE site_id=%s",
                values,
            )
        return self.get_site(site_id)

    def heartbeat(self, site_id: str, status: str = "online") -> None:
        self.update_site(site_id, watcher_status=status, last_seen=now_iso())

    def delete_site(self, site_id: str) -> bool:
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute("DELETE FROM korisec_site_blocks WHERE site_id=%s", (site_id,))
            cur.execute("DELETE FROM korisec_sites WHERE site_id=%s", (site_id,))
            return cur.rowcount > 0

    def remove_block(self, site_id: str, ip: str) -> None:
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute(
                "DELETE FROM korisec_site_blocks WHERE site_id=%s AND ip=%s",
                (site_id, ip),
            )

    def heartbeat_hosted(self) -> None:
        assert self._conn is not None
        now = now_iso()
        with self._conn.cursor() as cur:
            cur.execute(
                """
                UPDATE korisec_sites
                SET watcher_status='online', last_seen=%s, updated_at=NOW()
                WHERE attach='watcher'
                """,
                (now,),
            )

    def restore_quiet(self, site_id: str) -> Optional[dict[str, Any]]:
        site = self.get_site(site_id)
        if site is None:
            return None
        fields: dict[str, Any] = {
            "rate_limit_per_min": 60,
            "auth_rate_limit_per_min": 12,
            "challenge_scope": "probes",
            "last_attack_at": None,
        }
        if site.get("auto_escalated"):
            fields["mode"] = site.get("baseline_mode") or "protect"
            fields["auto_escalated"] = False
        return self.update_site(site_id, **fields)

    def get_action(self, action_id: str) -> Optional[dict[str, Any]]:
        assert self._conn is not None
        with self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT payload FROM korisec_actions WHERE action_id=%s",
                (action_id,),
            )
            row = cur.fetchone()
        return dict(row["payload"]) if row else None

    def set_action_status(self, action_id: str, status: str, **extra: Any) -> Optional[dict[str, Any]]:
        payload = self.get_action(action_id)
        if payload is None:
            return None
        payload["status"] = status
        payload.update(extra)
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute(
                """
                UPDATE korisec_actions
                SET status=%s, payload=%s
                WHERE action_id=%s
                """,
                (status, psycopg2.extras.Json(payload), action_id),
            )
        return payload

    def add_block(self, site_id: str, ip: str, reason: str = "") -> None:
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO korisec_site_blocks (site_id, ip, reason)
                VALUES (%s,%s,%s)
                ON CONFLICT (site_id, ip) DO UPDATE SET reason=EXCLUDED.reason
                """,
                (site_id, ip, reason),
            )

    def list_blocks(self, site_id: str) -> list[dict[str, Any]]:
        assert self._conn is not None
        with self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT ip, reason, created_at FROM korisec_site_blocks WHERE site_id=%s",
                (site_id,),
            )
            return [dict(r) for r in cur.fetchall()]

    def events_by_ids(self, event_ids: list[str]) -> list[dict[str, Any]]:
        if not event_ids:
            return []
        assert self._conn is not None
        with self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                SELECT payload FROM korisec_events
                WHERE payload->>'id' = ANY(%s)
                ORDER BY received_at DESC
                """,
                (event_ids,),
            )
            return [dict(r["payload"]) for r in cur.fetchall()]

    def recent_events(
        self, *, tenant_id: str, site_id: Optional[str] = None, minutes: int = 5, limit: int = 300
    ) -> list[dict[str, Any]]:
        assert self._conn is not None
        cutoff = datetime.now(timezone.utc) - timedelta(minutes=minutes)
        with self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            if site_id:
                cur.execute(
                    """
                    SELECT payload FROM korisec_events
                    WHERE tenant_id=%s
                      AND received_at >= %s
                      AND (
                        payload->'normalized'->>'site_id' = %s
                        OR payload->'raw'->>'site_id' = %s
                      )
                    ORDER BY received_at DESC
                    LIMIT %s
                    """,
                    (tenant_id, cutoff, site_id, site_id, limit),
                )
            else:
                cur.execute(
                    """
                    SELECT payload FROM korisec_events
                    WHERE tenant_id=%s AND received_at >= %s
                    ORDER BY received_at DESC
                    LIMIT %s
                    """,
                    (tenant_id, cutoff, limit),
                )
            return [dict(r["payload"]) for r in cur.fetchall()]

    def list_actions(self, tenant_id: Optional[str] = None, limit: int = 100) -> list[dict[str, Any]]:
        assert self._conn is not None
        with self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            if tenant_id:
                cur.execute(
                    """
                    SELECT payload FROM korisec_actions
                    WHERE tenant_id=%s
                    ORDER BY created_at DESC LIMIT %s
                    """,
                    (tenant_id, limit),
                )
            else:
                cur.execute(
                    "SELECT payload FROM korisec_actions ORDER BY created_at DESC LIMIT %s",
                    (limit,),
                )
            return [dict(r["payload"]) for r in cur.fetchall()]

    def runtime_sites(self) -> list[dict[str, Any]]:
        sites = []
        for site in self.list_sites():
            full = self.get_site(site["site_id"])
            if not full or not full.get("verified"):
                continue
            sites.append(
                {
                    "site_id": full["site_id"],
                    "tenant_id": full["tenant_id"],
                    "hostname": full["hostname"],
                    "origin_url": full["origin_url"],
                    "mode": full["mode"],
                    "challenge_secret": full["challenge_secret"],
                    "blocks": [b["ip"] for b in self.list_blocks(full["site_id"])],
                    "rate_limit_per_min": full.get("rate_limit_per_min") or 60,
                    "auth_rate_limit_per_min": full.get("auth_rate_limit_per_min") or 12,
                    "challenge_scope": full.get("challenge_scope") or "probes",
                    "auto_escalated": bool(full.get("auto_escalated")),
                }
            )
        return sites

    def _get_row(self, site_id: str) -> Optional[dict[str, Any]]:
        assert self._conn is not None
        with self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT * FROM korisec_sites WHERE site_id=%s", (site_id,))
            row = cur.fetchone()
        return dict(row) if row else None

    def _public(self, row: dict[str, Any], *, include_secrets: bool) -> dict[str, Any]:
        token_enc = row.get("cloudflare_token")
        out = {
            "site_id": row["site_id"],
            "tenant_id": row["tenant_id"],
            "name": row["name"],
            "hostname": row["hostname"],
            "origin_url": row["origin_url"],
            "mode": row["mode"],
            "attach": row["attach"],
            "watcher_status": row["watcher_status"],
            "last_seen": row["last_seen"],
            "cloudflare_zone_id": row.get("cloudflare_zone_id"),
            "cloudflare_connected": bool(token_enc and row.get("cloudflare_zone_id")),
            "auto_escalate": bool(row.get("auto_escalate", True)),
            "baseline_mode": row.get("baseline_mode") or "protect",
            "auto_escalated": bool(row.get("auto_escalated")),
            "last_attack_at": row.get("last_attack_at"),
            "rate_limit_per_min": int(row.get("rate_limit_per_min") or 60),
            "auth_rate_limit_per_min": int(row.get("auth_rate_limit_per_min") or 12),
            "challenge_scope": row.get("challenge_scope") or "probes",
            "verify_token": row.get("verify_token"),
            "verified": bool(row.get("verified")),
            "verified_at": row.get("verified_at"),
            "inventory_at": row.get("inventory_at"),
            "created_at": str(row.get("created_at") or ""),
        }
        raw_inventory = row.get("inventory_json")
        if raw_inventory:
            try:
                import json

                out["inventory"] = json.loads(raw_inventory)
            except Exception:
                out["inventory"] = None
        if include_secrets:
            out["challenge_secret"] = row["challenge_secret"]
            if token_enc:
                try:
                    out["cloudflare_token"] = decrypt_api_key(token_enc)
                except Exception:
                    out["cloudflare_token"] = None
        return out


def get_site_store() -> SiteStore:
    global _STORE
    if _STORE is None:
        _STORE = SiteStore()
    return _STORE
