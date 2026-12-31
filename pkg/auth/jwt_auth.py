"""JWT authentication for local dashboard users (self-hosted or Cloud).

Users are created on *your* control plane via signup/login — not on a central SaaS registry.
Phase 0: in-memory user store with PBKDF2 password hashing.
Phase 1: Postgres-backed users table with email verification, OAuth, etc.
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

_JWT_DEFAULT = "dev-jwt-secret-change-in-prod"
JWT_SECRET = read_secret("KORISEC_JWT_SECRET", default=_JWT_DEFAULT) or _JWT_DEFAULT
JWT_ALGORITHM = "HS256"
JWT_EXPIRY_SECONDS = 86400  # 24 hours
TRIAL_DAYS = 14

# In-memory user store (Phase 0).
_users: dict[str, dict] = {}
_bootstrap_attempted = False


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
    if email in _users:
        return
    try:
        create_user(email, password)
    except ValueError:
        pass


def reload_jwt_secret() -> None:
    """Reload signing secret after environment / file mounts (startup)."""
    global JWT_SECRET
    JWT_SECRET = read_secret("KORISEC_JWT_SECRET", default=_JWT_DEFAULT) or _JWT_DEFAULT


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
        "hosted_models": plan_includes_hosted_models(plan),
        "subscription_active": bool(user.get("billing_subscription_code")),
    }


def create_user(email: str, password: str) -> dict:
    email = email.strip().lower()
    if email in _users:
        raise ValueError("user already exists")
    user_id = secrets.token_hex(16)
    now = time.time()
    user = {
        "id": user_id,
        "email": email,
        "tenant_id": user_id,
        "password_hash": _hash_password(password),
        "created_at": now,
        "plan": "trial",
        "trial_ends_at": now + TRIAL_DAYS * 86400,
        "billing_customer_code": None,
        "billing_subscription_code": None,
    }
    _users[email] = user
    return _public_user(user)


def authenticate(email: str, password: str) -> Optional[dict]:
    _maybe_bootstrap_admin()
    email = email.strip().lower()
    user = _users.get(email)
    if user is None:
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
        tenant_id = payload.get("tenant_id") or user_id
        return {
            "id": user_id,
            "email": payload["email"],
            "tenant_id": tenant_id,
        }
    except Exception:
        return None


def get_user_by_id(user_id: str) -> Optional[dict]:
    for u in _users.values():
        if u["id"] == user_id:
            return _public_user(u)
    return None


def _user_record_by_id(user_id: str) -> Optional[dict]:
    for u in _users.values():
        if u["id"] == user_id:
            return u
    return None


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
    return get_billing_record(user_id)


def find_user_id_by_billing_customer(customer_code: str) -> Optional[str]:
    for u in _users.values():
        if u.get("billing_customer_code") == customer_code:
            return u["id"]
    return None


def find_user_id_by_email(email: str) -> Optional[str]:
    user = _users.get(email.strip().lower())
    return user["id"] if user else None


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
    """Right to erasure — removes dashboard user credentials (Phase 0)."""
    for email, user in list(_users.items()):
        if user["id"] == user_id:
            del _users[email]
            return True
    return False
