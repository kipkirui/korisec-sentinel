"""JWT authentication for Cloud dashboard users.

Postgres-backed users with email verification, Google OAuth, and billing fields.
Falls back to process memory only when KORISEC_DB_DSN is unset (local eval).
"""
from __future__ import annotations

import hashlib
import hmac
import os
import secrets
import time
from typing import Optional

import jwt

from pkg.auth.env_secrets import read_secret

try:
    import psycopg2
    import psycopg2.extras
except ImportError:  # pragma: no cover
    psycopg2 = None

_JWT_DEFAULT = "dev-jwt-secret-change-in-prod"
JWT_SECRET = read_secret("KORISEC_JWT_SECRET", default=_JWT_DEFAULT) or _JWT_DEFAULT
JWT_ALGORITHM = "HS256"
JWT_EXPIRY_SECONDS = 86400  # 24 hours
TRIAL_DAYS = 14

_users: dict[str, dict] = {}
_bootstrap_attempted = False
_schema_ready = False


def _dsn() -> str:
    return (os.getenv("KORISEC_DB_DSN") or "").strip()


def _pg_enabled() -> bool:
    return bool(psycopg2 and _dsn())


def _connect():
    conn = psycopg2.connect(_dsn())
    conn.autocommit = True
    return conn


def ensure_schema() -> None:
    global _schema_ready
    if _schema_ready or not _pg_enabled():
        return
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT pg_advisory_lock(87231401)")
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS cloud_users (
                    id TEXT PRIMARY KEY,
                    email TEXT UNIQUE NOT NULL,
                    tenant_id TEXT NOT NULL,
                    password_hash TEXT,
                    google_id TEXT UNIQUE,
                    first_name TEXT,
                    last_name TEXT,
                    email_verified BOOLEAN NOT NULL DEFAULT FALSE,
                    created_at DOUBLE PRECISION NOT NULL,
                    plan TEXT NOT NULL DEFAULT 'trial',
                    trial_ends_at DOUBLE PRECISION,
                    billing_customer_code TEXT,
                    billing_subscription_code TEXT
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS cloud_email_tokens (
                    token_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES cloud_users(id) ON DELETE CASCADE,
                    purpose TEXT NOT NULL,
                    expires_at DOUBLE PRECISION NOT NULL,
                    used_at DOUBLE PRECISION
                )
                """
            )
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS cloud_oauth_codes (
                    code_hash TEXT PRIMARY KEY,
                    user_id TEXT NOT NULL REFERENCES cloud_users(id) ON DELETE CASCADE,
                    expires_at DOUBLE PRECISION NOT NULL,
                    used_at DOUBLE PRECISION
                )
                """
            )
            cur.execute("SELECT pg_advisory_unlock(87231401)")
    _schema_ready = True


def _row_to_user(row: dict) -> dict:
    return {
        "id": row["id"],
        "email": row["email"],
        "tenant_id": row["tenant_id"],
        "password_hash": row.get("password_hash"),
        "google_id": row.get("google_id"),
        "first_name": row.get("first_name"),
        "last_name": row.get("last_name"),
        "email_verified": bool(row.get("email_verified")),
        "created_at": row.get("created_at"),
        "plan": row.get("plan") or "trial",
        "trial_ends_at": row.get("trial_ends_at"),
        "billing_customer_code": row.get("billing_customer_code"),
        "billing_subscription_code": row.get("billing_subscription_code"),
    }


def _fetch_by_email(email: str) -> Optional[dict]:
    email = email.strip().lower()
    if not _pg_enabled():
        return _users.get(email)
    ensure_schema()
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT * FROM cloud_users WHERE email = %s", (email,))
            row = cur.fetchone()
    return _row_to_user(row) if row else None


def _user_record_by_id(user_id: str) -> Optional[dict]:
    if not _pg_enabled():
        for u in _users.values():
            if u["id"] == user_id:
                return u
        return None
    ensure_schema()
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT * FROM cloud_users WHERE id = %s", (user_id,))
            row = cur.fetchone()
    return _row_to_user(row) if row else None


def _save_user(user: dict) -> None:
    if not _pg_enabled():
        _users[user["email"]] = user
        return
    ensure_schema()
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO cloud_users (
                    id, email, tenant_id, password_hash, google_id, first_name, last_name,
                    email_verified, created_at, plan, trial_ends_at,
                    billing_customer_code, billing_subscription_code
                ) VALUES (
                    %(id)s, %(email)s, %(tenant_id)s, %(password_hash)s, %(google_id)s,
                    %(first_name)s, %(last_name)s, %(email_verified)s, %(created_at)s,
                    %(plan)s, %(trial_ends_at)s, %(billing_customer_code)s,
                    %(billing_subscription_code)s
                )
                ON CONFLICT (id) DO UPDATE SET
                    email = EXCLUDED.email,
                    tenant_id = EXCLUDED.tenant_id,
                    password_hash = EXCLUDED.password_hash,
                    google_id = EXCLUDED.google_id,
                    first_name = EXCLUDED.first_name,
                    last_name = EXCLUDED.last_name,
                    email_verified = EXCLUDED.email_verified,
                    plan = EXCLUDED.plan,
                    trial_ends_at = EXCLUDED.trial_ends_at,
                    billing_customer_code = EXCLUDED.billing_customer_code,
                    billing_subscription_code = EXCLUDED.billing_subscription_code
                """,
                user,
            )


def _maybe_bootstrap_admin() -> None:
    global _bootstrap_attempted
    if _bootstrap_attempted:
        return
    _bootstrap_attempted = True
    email = read_secret("KORISEC_BOOTSTRAP_ADMIN_EMAIL")
    password = read_secret("KORISEC_BOOTSTRAP_ADMIN_PASSWORD")
    if not email or not password:
        return
    email = email.strip().lower()
    if _fetch_by_email(email):
        return
    try:
        create_user(email, password, email_verified=True)
    except ValueError:
        pass


def reload_jwt_secret() -> None:
    """Reload signing secret after environment / file mounts (startup)."""
    global JWT_SECRET
    JWT_SECRET = read_secret("KORISEC_JWT_SECRET", default=_JWT_DEFAULT) or _JWT_DEFAULT
    ensure_schema()


def _hash_password(password: str) -> str:
    salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 260000)
    return f"{salt}:{dk.hex()}"


def _verify_password(password: str, stored: str) -> bool:
    try:
        salt, dk_hex = stored.split(":")
    except ValueError:
        return False
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt.encode(), 260000)
    return hmac.compare_digest(dk.hex(), dk_hex)


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()


def _public_user(user: dict) -> dict:
    """Fields safe to return to the authenticated user or export."""
    from pkg.billing.catalog import plan_includes_hosted_models

    tenant_id = user.get("tenant_id") or user["id"]
    plan = user.get("plan") or "trial"
    return {
        "id": user["id"],
        "email": user["email"],
        "tenant_id": tenant_id,
        "created_at": user.get("created_at"),
        "plan": plan,
        "trial_ends_at": user.get("trial_ends_at"),
        "email_verified": bool(user.get("email_verified")),
        "first_name": user.get("first_name"),
        "last_name": user.get("last_name"),
        "hosted_models": plan_includes_hosted_models(plan),
        "subscription_active": bool(user.get("billing_subscription_code")),
    }


def create_user(
    email: str,
    password: str | None = None,
    *,
    email_verified: bool = False,
    google_id: str | None = None,
    first_name: str | None = None,
    last_name: str | None = None,
) -> dict:
    email = email.strip().lower()
    if _fetch_by_email(email):
        raise ValueError("user already exists")
    user_id = secrets.token_hex(16)
    now = time.time()
    user = {
        "id": user_id,
        "email": email,
        "tenant_id": user_id,
        "password_hash": _hash_password(password) if password else None,
        "google_id": google_id,
        "first_name": first_name,
        "last_name": last_name,
        "email_verified": bool(email_verified),
        "created_at": now,
        "plan": "trial",
        "trial_ends_at": now + TRIAL_DAYS * 86400,
        "billing_customer_code": None,
        "billing_subscription_code": None,
    }
    _save_user(user)
    return _public_user(user)


def authenticate(email: str, password: str) -> Optional[dict]:
    _maybe_bootstrap_admin()
    user = _fetch_by_email(email)
    if user is None or not user.get("password_hash"):
        return None
    if not _verify_password(password, user["password_hash"]):
        return None
    return _public_user(user)


def issue_token(user: dict) -> str:
    tenant_id = user.get("tenant_id") or user["id"]
    payload = {
        "sub": user["id"],
        "email": user["email"],
        "tenant_id": tenant_id,
        "iat": int(time.time()),
        "exp": int(time.time()) + JWT_EXPIRY_SECONDS,
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def verify_token(token: str) -> Optional[dict]:
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        user_id = payload["sub"]
        record = _user_record_by_id(user_id)
        if record is None:
            # Token issued before persistence, or memory-only eval.
            tenant_id = payload.get("tenant_id") or user_id
            return {
                "id": user_id,
                "email": payload["email"],
                "tenant_id": tenant_id,
            }
        return {
            "id": record["id"],
            "email": record["email"],
            "tenant_id": record.get("tenant_id") or record["id"],
        }
    except Exception:
        return None


def get_user_by_id(user_id: str) -> Optional[dict]:
    user = _user_record_by_id(user_id)
    return _public_user(user) if user else None


def get_billing_record(user_id: str) -> Optional[dict]:
    """Internal billing fields for checkout / webhooks."""
    user = _user_record_by_id(user_id)
    if user is None:
        return None
    return {
        "id": user["id"],
        "email": user["email"],
        "plan": user.get("plan") or "trial",
        "trial_ends_at": user.get("trial_ends_at"),
        "billing_customer_code": user.get("billing_customer_code"),
        "billing_subscription_code": user.get("billing_subscription_code"),
    }


def update_billing_record(user_id: str, **fields) -> Optional[dict]:
    user = _user_record_by_id(user_id)
    if user is None:
        return None
    allowed = {
        "plan",
        "trial_ends_at",
        "billing_customer_code",
        "billing_subscription_code",
    }
    for key, value in fields.items():
        if key in allowed:
            user[key] = value
    _save_user(user)
    return get_billing_record(user_id)


def find_user_id_by_billing_customer(customer_code: str) -> Optional[str]:
    if not customer_code:
        return None
    if not _pg_enabled():
        for u in _users.values():
            if u.get("billing_customer_code") == customer_code:
                return u["id"]
        return None
    ensure_schema()
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                "SELECT id FROM cloud_users WHERE billing_customer_code = %s",
                (customer_code,),
            )
            row = cur.fetchone()
    return row[0] if row else None


def find_user_id_by_email(email: str) -> Optional[str]:
    user = _fetch_by_email(email)
    return user["id"] if user else None


def find_user_by_google_id(google_id: str) -> Optional[dict]:
    if not google_id:
        return None
    if not _pg_enabled():
        for u in _users.values():
            if u.get("google_id") == google_id:
                return u
        return None
    ensure_schema()
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute("SELECT * FROM cloud_users WHERE google_id = %s", (google_id,))
            row = cur.fetchone()
    return _row_to_user(row) if row else None


def upsert_google_user(
    *,
    google_id: str,
    email: str,
    email_verified: bool,
    first_name: str | None,
    last_name: str | None,
) -> tuple[dict, bool]:
    existing = find_user_by_google_id(google_id)
    created = False
    if existing is None:
        existing = _fetch_by_email(email)
        if existing is None:
            public = create_user(
                email,
                None,
                email_verified=email_verified,
                google_id=google_id,
                first_name=first_name,
                last_name=last_name,
            )
            return public, True
        existing["google_id"] = google_id
        if first_name and not existing.get("first_name"):
            existing["first_name"] = first_name
        if last_name and not existing.get("last_name"):
            existing["last_name"] = last_name
        if email_verified:
            existing["email_verified"] = True
        _save_user(existing)
    return _public_user(existing), created


def store_email_token(user_id: str, purpose: str, token: str, ttl_seconds: int) -> None:
    ensure_schema()
    token_hash = hash_token(token)
    expires = time.time() + ttl_seconds
    if not _pg_enabled():
        return
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO cloud_email_tokens (token_hash, user_id, purpose, expires_at)
                VALUES (%s, %s, %s, %s)
                """,
                (token_hash, user_id, purpose, expires),
            )


def consume_email_token(token: str, purpose: str) -> Optional[str]:
    if not _pg_enabled():
        return None
    ensure_schema()
    now = time.time()
    token_hash = hash_token(token)
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                SELECT user_id, expires_at, used_at
                FROM cloud_email_tokens
                WHERE token_hash = %s AND purpose = %s
                """,
                (token_hash, purpose),
            )
            row = cur.fetchone()
            if not row or row["used_at"] is not None or row["expires_at"] < now:
                return None
            cur.execute(
                "UPDATE cloud_email_tokens SET used_at = %s WHERE token_hash = %s",
                (now, token_hash),
            )
            return row["user_id"]


def mark_email_verified(user_id: str) -> Optional[dict]:
    user = _user_record_by_id(user_id)
    if user is None:
        return None
    user["email_verified"] = True
    _save_user(user)
    return _public_user(user)


def set_password(user_id: str, password: str) -> Optional[dict]:
    user = _user_record_by_id(user_id)
    if user is None:
        return None
    user["password_hash"] = _hash_password(password)
    user["email_verified"] = True
    _save_user(user)
    return _public_user(user)


def store_oauth_code(user_id: str, code: str, ttl_seconds: int = 120) -> None:
    if not _pg_enabled():
        return
    ensure_schema()
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO cloud_oauth_codes (code_hash, user_id, expires_at)
                VALUES (%s, %s, %s)
                """,
                (hash_token(code), user_id, time.time() + ttl_seconds),
            )


def consume_oauth_code(code: str) -> Optional[dict]:
    if not _pg_enabled():
        return None
    ensure_schema()
    now = time.time()
    code_hash = hash_token(code)
    with _connect() as conn:
        with conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor) as cur:
            cur.execute(
                """
                SELECT user_id, expires_at, used_at
                FROM cloud_oauth_codes WHERE code_hash = %s
                """,
                (code_hash,),
            )
            row = cur.fetchone()
            if not row or row["used_at"] is not None or row["expires_at"] < now:
                return None
            cur.execute(
                "UPDATE cloud_oauth_codes SET used_at = %s WHERE code_hash = %s",
                (now, code_hash),
            )
    return get_user_by_id(row["user_id"])


def export_user_account(user_id: str) -> Optional[dict]:
    """GDPR portability — account metadata only (Phase 0)."""
    user = _user_record_by_id(user_id)
    if user is None:
        return None
    return {
        "account": _public_user(user),
        "exported_at": time.time(),
        "note": "Operational data (campaigns, audit) are scoped to your tenant_id and can be exported via the SOC audit API where enabled.",
    }


def delete_user_account(user_id: str) -> bool:
    """Right to erasure — removes dashboard user credentials."""
    if not _pg_enabled():
        for email, user in list(_users.items()):
            if user["id"] == user_id:
                del _users[email]
                return True
        return False
    ensure_schema()
    with _connect() as conn:
        with conn.cursor() as cur:
            cur.execute("DELETE FROM cloud_users WHERE id = %s", (user_id,))
            return cur.rowcount > 0
