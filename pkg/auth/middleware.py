"""FastAPI authentication dependencies (§20 auth).

Applies API key authentication to control plane routes. Mutating endpoints
(POST /actions, POST /fight-mode, PUT /policy/active) require the ``automation``
or ``*`` scope; read endpoints accept any valid key.

Usage::

    from fastapi import Depends, Security
    from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
    from pkg.auth import require_api_key, APIKeyScope

    @app.post("/actions")
    async def create_action(credentials: HTTPAuthorizationCredentials = Security(bearer),
                            api_key = Depends(require_api_key("automation"))):
        ...
"""

from __future__ import annotations

from typing import Optional

from fastapi import Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials

from pkg.auth.api_key import APIKeyStore, constant_time_compare

bearer_scheme = HTTPBearer(auto_error=False)

# Module-level store, seeded from env at import time.
_store: Optional[APIKeyStore] = None


def _get_store() -> APIKeyStore:
    global _store
    if _store is None:
        _store = APIKeyStore.from_env()
    return _store


def _extract_key(credentials: Optional[HTTPAuthorizationCredentials]) -> Optional[str]:
    if credentials is None:
        return None
    scheme = credentials.scheme.strip()
    if constant_time_compare(scheme.lower(), "bearer"):
        return credentials.credentials
    return None


def require_api_key(required_scope: str = "automation"):
    """Return a FastAPI dependency that validates a Bearer API key.

    ``required_scope`` is one of ``automation``, ``*``, or any custom scope.
    """

    async def dependency(
        credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
    ) -> APIKey:
        store = _get_store()
        key_value = _extract_key(credentials)
        if key_value is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="missing or invalid Authorization header",
                headers={"WWW-Authenticate": "Bearer"},
            )
        api_key = store.lookup(key_value)
        if api_key is None or not constant_time_compare(api_key.key, key_value):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="invalid API key",
                headers={"WWW-Authenticate": "Bearer"},
            )
        if not api_key.has_scope(required_scope):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"API key lacks required scope: {required_scope}",
            )
        return api_key

    return dependency


# Convenience dependencies for common scopes.
require_automation = require_api_key("automation")
require_admin = require_api_key("*")

__all__ = ["require_api_key", "require_automation", "require_admin", "bearer_scheme"]
