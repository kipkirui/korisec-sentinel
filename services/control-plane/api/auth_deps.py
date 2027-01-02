"""FastAPI auth dependencies for the control plane (§20 auth).

Mutating endpoints require a Bearer API key with the ``automation`` or ``*``
scope. Read endpoints accept any valid key. Secrets come from env vars
(KORISEC_API_KEY, KORISEC_API_KEYS) — never committed (§13.6).
"""

from __future__ import annotations

from typing import Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from deps import get_auth
from pkg.auth.api_key import constant_time_compare
from pkg.auth.jwt_auth import verify_token

bearer_scheme = HTTPBearer(auto_error=False)


def _extract_key(
    credentials: Optional[HTTPAuthorizationCredentials],
) -> Optional[str]:
    if credentials is None:
        return None
    if constant_time_compare(credentials.scheme.strip().lower(), "bearer"):
        return credentials.credentials
    return None


def _resolve(credentials):
    """Resolve credentials to an APIKey-like object. Accepts JWT or API key."""
    key_value = _extract_key(credentials)
    if key_value is None:
        return None, None
    # Try JWT first.
    user = verify_token(key_value)
    if user is not None:
        # JWT users get admin scope.
        class _JWTUser:
            key = key_value
            scopes = {"*"}
            label = user["email"]

            def has_scope(self, scope):
                return True

        return _JWTUser(), user
    # Fall back to API key store.
    store = get_auth()
    api_key = store.lookup(key_value)
    if api_key is not None and constant_time_compare(api_key.key, key_value):
        return api_key, None
    return None, None


def require_scope(required_scope: str = "automation"):
    """Return a FastAPI dependency validating a Bearer token (JWT or API key)."""

    async def dependency(
        credentials: Optional[HTTPAuthorizationCredentials] = Depends(
            bearer_scheme
        ),
    ):
        api_key, user = _resolve(credentials)
        if api_key is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="missing or invalid Authorization header",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if not api_key.has_scope(required_scope):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"API key lacks required scope: {required_scope}",
            )
        return api_key

    return dependency


async def require_dashboard_user(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
):
    """JWT-only — dashboard account actions (export/delete profile)."""
    _api_key, user = _resolve(credentials)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="dashboard session required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


require_automation = require_scope("automation")
require_admin = require_scope("*")


async def require_operator(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
):
    """Operator API key only — not a dashboard JWT."""
    api_key, user = _resolve(credentials)
    if api_key is None or user is not None or not api_key.has_scope("*"):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="operator key required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return {"api_key": api_key}


def enforce_tenant_scope(ctx: dict, tenant_id: str) -> None:
    """JWT user or tenant-scoped automation key must match tenant_id."""
    user = ctx.get("user")
    if user is not None:
        expected = user.get("tenant_id") or user["id"]
        if tenant_id != expected:
            raise HTTPException(status_code=403, detail="tenant mismatch")
        return
    api_key = ctx.get("api_key")
    if api_key is not None and getattr(api_key, "tenant_id", None):
        if tenant_id != api_key.tenant_id:
            raise HTTPException(status_code=403, detail="tenant mismatch for automation key")


async def automation_context(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
):
    """Automation auth plus optional dashboard user (JWT) for tenant-scoped LLM APIs."""
    api_key, user = _resolve(credentials)
    if api_key is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="missing or invalid Authorization header",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not api_key.has_scope("automation"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="API key lacks required scope: automation",
        )
    return {"api_key": api_key, "user": user}


__all__ = [
    "bearer_scheme",
    "require_scope",
    "require_automation",
    "require_admin",
    "require_operator",
    "require_dashboard_user",
    "automation_context",
    "enforce_tenant_scope",
]
