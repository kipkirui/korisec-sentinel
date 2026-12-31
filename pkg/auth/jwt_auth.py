"""JWT-based SaaS user authentication (standard email/password login).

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

JWT_SECRET = os.getenv("KORISEC_JWT_SECRET", "dev-jwt-secret-change-in-prod")
JWT_ALGORITHM = "HS256"
JWT_EXPIRY_SECONDS = 86400  # 24 hours

# In-memory user store (Phase 0).
_users: dict[str, dict] = {}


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


def create_user(email: str, password: str) -> dict:
    email = email.strip().lower()
    if email in _users:
        raise ValueError("user already exists")
    user = {
        "id": secrets.token_hex(16),
        "email": email,
        "password_hash": _hash_password(password),
        "created_at": time.time(),
    }
    _users[email] = user
    return {"id": user["id"], "email": user["email"]}


def authenticate(email: str, password: str) -> Optional[dict]:
    email = email.strip().lower()
    user = _users.get(email)
    if user is None:
        return None
    if not _verify_password(password, user["password_hash"]):
        return None
    return {"id": user["id"], "email": user["email"]}


def issue_token(user: dict) -> str:
    payload = {
        "sub": user["id"],
        "email": user["email"],
        "iat": int(time.time()),
        "exp": int(time.time()) + JWT_EXPIRY_SECONDS,
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)


def verify_token(token: str) -> Optional[dict]:
    try:
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        return {"id": payload["sub"], "email": payload["email"]}
    except Exception:
        return None


def get_user_by_id(user_id: str) -> Optional[dict]:
    for u in _users.values():
        if u["id"] == user_id:
            return {"id": u["id"], "email": u["email"]}
    return None
