"""Postgres store for forge connections and linked repositories."""

from __future__ import annotations

import os
from typing import Any, Optional

try:
    import psycopg2
    import psycopg2.extras
except ImportError:  # pragma: no cover
    psycopg2 = None

from datetime import datetime, timedelta, timezone

from pkg.core.identifiers import new_uuid, now_iso
from pkg.llm.secrets import decrypt_api_key, encrypt_api_key

_STORE: Optional["RepoStore"] = None


class RepoStore:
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
                CREATE TABLE IF NOT EXISTS korisec_github_accounts (
                    tenant_id TEXT PRIMARY KEY,
                    login TEXT,
                    auth_type TEXT NOT NULL DEFAULT 'token',
                    token_enc TEXT,
                    installation_id TEXT,
                    scopes TEXT,
                    connected_at TEXT,
                    refresh_token_enc TEXT,
                    token_expires_at TEXT,
                    updated_at TIMESTAMPTZ DEFAULT NOW()
                )
                """
            )
            cur.execute(
                "ALTER TABLE korisec_github_accounts ADD COLUMN IF NOT EXISTS refresh_token_enc TEXT"
            )
            cur.execute(
                "ALTER TABLE korisec_github_accounts ADD COLUMN IF NOT EXISTS token_expires_at TEXT"
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS korisec_repos (
                    repo_id TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    forge TEXT NOT NULL DEFAULT 'github',
                    url TEXT NOT NULL,
                    owner TEXT,
                    name TEXT,
                    branches TEXT NOT NULL DEFAULT 'main',
                    read_only BOOLEAN NOT NULL DEFAULT TRUE,
                    private BOOLEAN NOT NULL DEFAULT FALSE,
                    last_indexed TEXT,
                    last_error TEXT,
                    created_at TIMESTAMPTZ DEFAULT NOW(),
                    UNIQUE (tenant_id, url)
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS korisec_github_states (
                    state TEXT PRIMARY KEY,
                    tenant_id TEXT NOT NULL,
                    created_at TIMESTAMPTZ DEFAULT NOW()
                )
                """
            )

    def save_github_account(
        self,
        tenant_id: str,
        *,
        login: str,
        token: Optional[str] = None,
        auth_type: str = "token",
        installation_id: Optional[str] = None,
        scopes: Optional[list[str]] = None,
        refresh_token: Optional[str] = None,
        expires_in: Optional[int] = None,
    ) -> dict[str, Any]:
        assert self._conn is not None
        token_enc = encrypt_api_key(token) if token else None
        refresh_enc = encrypt_api_key(refresh_token) if refresh_token else None
        expires_at = None
        if expires_in:
            expires_at = (datetime.now(timezone.utc) + timedelta(seconds=int(expires_in))).isoformat()
        with self._conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO korisec_github_accounts
                    (tenant_id, login, auth_type, token_enc, installation_id, scopes, connected_at,
                     refresh_token_enc, token_expires_at)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT (tenant_id) DO UPDATE SET
                    login=EXCLUDED.login,
                    auth_type=EXCLUDED.auth_type,
                    token_enc=COALESCE(EXCLUDED.token_enc, korisec_github_accounts.token_enc),
                    installation_id=COALESCE(EXCLUDED.installation_id, korisec_github_accounts.installation_id),
                    scopes=EXCLUDED.scopes,
                    connected_at=EXCLUDED.connected_at,
                    refresh_token_enc=CASE WHEN EXCLUDED.auth_type='oauth' THEN EXCLUDED.refresh_token_enc ELSE COALESCE(EXCLUDED.refresh_token_enc, korisec_github_accounts.refresh_token_enc) END,
                    token_expires_at=CASE WHEN EXCLUDED.auth_type='oauth' THEN EXCLUDED.token_expires_at ELSE COALESCE(EXCLUDED.token_expires_at, korisec_github_accounts.token_expires_at) END,
                    updated_at=NOW()
                """,
                (
                    tenant_id,
                    login,
                    auth_type,
                    token_enc,
                    installation_id,
                    ",".join(scopes or []),
                    now_iso(),
                    refresh_enc,
                    expires_at,
                ),
            )
        return self.github_status(tenant_id)

    def github_status(self, tenant_id: str) -> dict[str, Any]:
        row = self._github_row(tenant_id)
        if not row:
            return {"connected": False}
        return {
            "connected": True,
            "login": row.get("login"),
            "auth_type": row.get("auth_type") or "token",
            "installation_id": row.get("installation_id"),
            "scopes": [s for s in str(row.get("scopes") or "").split(",") if s],
            "connected_at": row.get("connected_at"),
        }

    def github_token(self, tenant_id: str) -> Optional[str]:
        row = self._github_row(tenant_id)
        if not row:
            return None
        if row.get("auth_type") == "app" and row.get("installation_id"):
            from pkg.repos.github import installation_token

            return installation_token(str(row["installation_id"]))
        token_enc = row.get("token_enc")
        if not token_enc:
            return None
        token = decrypt_api_key(token_enc)
        if row.get("auth_type") == "oauth" and self._oauth_token_stale(row.get("token_expires_at")):
            refreshed = self._refresh_oauth(tenant_id, row)
            if refreshed:
                return refreshed
        return token

    def _oauth_token_stale(self, expires_at: Optional[str]) -> bool:
        if not expires_at:
            return False
        try:
            when = datetime.fromisoformat(str(expires_at).replace("Z", "+00:00"))
        except ValueError:
            return False
        if when.tzinfo is None:
            when = when.replace(tzinfo=timezone.utc)
        return when <= datetime.now(timezone.utc) + timedelta(minutes=5)

    def _refresh_oauth(self, tenant_id: str, row: dict[str, Any]) -> Optional[str]:
        refresh_enc = row.get("refresh_token_enc")
        if not refresh_enc:
            return None
        from pkg.repos.github import refresh_oauth_token

        try:
            data = refresh_oauth_token(decrypt_api_key(refresh_enc))
        except Exception:
            return None
        access = data.get("access_token")
        if not access:
            return None
        self.save_github_account(
            tenant_id,
            login=str(row.get("login") or ""),
            token=access,
            auth_type="oauth",
            scopes=[s for s in str(row.get("scopes") or "").split(",") if s],
            refresh_token=data.get("refresh_token"),
            expires_in=int(data["expires_in"]) if data.get("expires_in") else None,
        )
        return access

    def disconnect_github(self, tenant_id: str) -> None:
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute("DELETE FROM korisec_github_accounts WHERE tenant_id=%s", (tenant_id,))

    def save_state(self, state: str, tenant_id: str) -> None:
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute(
                "INSERT INTO korisec_github_states (state, tenant_id) VALUES (%s,%s)",
                (state, tenant_id),
            )

    def consume_state(self, state: str) -> Optional[str]:
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute(
                """
                DELETE FROM korisec_github_states
                WHERE state=%s AND created_at > NOW() - INTERVAL '15 minutes'
                RETURNING tenant_id
                """,
                (state,),
            )
            row = cur.fetchone()
            cur.execute(
                "DELETE FROM korisec_github_states WHERE created_at <= NOW() - INTERVAL '15 minutes'"
            )
        return row[0] if row else None

    def list_repos(self, tenant_id: str) -> list[dict[str, Any]]:
        assert self._conn is not None
        with self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT * FROM korisec_repos WHERE tenant_id=%s ORDER BY created_at DESC",
                (tenant_id,),
            )
            return [self._public_repo(dict(r)) for r in cur.fetchall()]

    def get_repo(self, tenant_id: str, repo_id: str) -> Optional[dict[str, Any]]:
        assert self._conn is not None
        with self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT * FROM korisec_repos WHERE tenant_id=%s AND repo_id=%s",
                (tenant_id, repo_id),
            )
            row = cur.fetchone()
        return self._public_repo(dict(row)) if row else None

    def upsert_repo(
        self,
        tenant_id: str,
        *,
        url: str,
        owner: str,
        name: str,
        branches: list[str],
        read_only: bool,
        private: bool,
        forge: str = "github",
    ) -> dict[str, Any]:
        assert self._conn is not None
        repo_id = new_uuid()
        with self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                INSERT INTO korisec_repos
                    (repo_id, tenant_id, forge, url, owner, name, branches, read_only, private)
                VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
                ON CONFLICT (tenant_id, url) DO UPDATE SET
                    branches=EXCLUDED.branches,
                    read_only=EXCLUDED.read_only,
                    private=EXCLUDED.private,
                    owner=EXCLUDED.owner,
                    name=EXCLUDED.name
                RETURNING *
                """,
                (
                    repo_id,
                    tenant_id,
                    forge,
                    url,
                    owner,
                    name,
                    ",".join(branches or ["main"]),
                    read_only,
                    private,
                ),
            )
            row = cur.fetchone()
        return self._public_repo(dict(row))

    def mark_indexed(self, repo_id: str, *, error: Optional[str] = None) -> None:
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute(
                """
                UPDATE korisec_repos
                SET last_indexed=%s, last_error=%s
                WHERE repo_id=%s
                """,
                (now_iso() if not error else None, error, repo_id),
            )

    def delete_repo(self, tenant_id: str, repo_id: str) -> bool:
        assert self._conn is not None
        with self._conn.cursor() as cur:
            cur.execute(
                "DELETE FROM korisec_repos WHERE tenant_id=%s AND repo_id=%s",
                (tenant_id, repo_id),
            )
            return cur.rowcount > 0

    def _github_row(self, tenant_id: str) -> Optional[dict[str, Any]]:
        assert self._conn is not None
        with self._conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                "SELECT * FROM korisec_github_accounts WHERE tenant_id=%s",
                (tenant_id,),
            )
            row = cur.fetchone()
        return dict(row) if row else None

    def _public_repo(self, row: dict[str, Any]) -> dict[str, Any]:
        return {
            "repo_id": row["repo_id"],
            "forge": row.get("forge") or "github",
            "url": row["url"],
            "owner": row.get("owner"),
            "name": row.get("name"),
            "branches": [b for b in str(row.get("branches") or "main").split(",") if b],
            "read_only": bool(row.get("read_only", True)),
            "private": bool(row.get("private")),
            "last_indexed": row.get("last_indexed"),
            "last_error": row.get("last_error"),
        }


def get_repo_store() -> RepoStore:
    global _STORE
    if _STORE is None:
        _STORE = RepoStore()
    return _STORE
