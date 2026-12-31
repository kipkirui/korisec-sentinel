"""Policy helpers for customer LLM API keys."""

from __future__ import annotations

import os

from pkg.auth.env_secrets import read_secret
from pkg.llm.secrets import encryption_available


def secrets_enforced() -> bool:
    profile = os.getenv("KORISEC_PROFILE", "").strip().lower()
    flag = os.getenv("KORISEC_ENFORCE_SECRETS", "").strip().lower()
    if flag in ("1", "true", "yes", "on"):
        return True
    if flag in ("0", "false", "no", "off"):
        return False
    return profile in ("production", "compose", "selfhosted")


def require_encrypted_provider_keys() -> None:
    """Fail if we would persist provider keys without encryption."""
    if not secrets_enforced():
        return
    if not encryption_available():
        raise RuntimeError(
            "LLM_ROUTER_MASTER_KEY is required to store provider API keys in this profile. "
            "Run: python -m tools.bootstrap_secrets"
        )
    if read_secret("LLM_ROUTER_MASTER_KEY") is None:
        raise RuntimeError("LLM_ROUTER_MASTER_KEY (or _FILE) must be set when KORISEC_ENFORCE_SECRETS is enabled")


def resolve_tenant_id(*, user: dict | None = None, api_key=None) -> str:
    """Isolation boundary for per-tenant provider key files."""
    if user is not None:
        return str(user.get("tenant_id") or user["id"])
    tid = getattr(api_key, "tenant_id", None) if api_key is not None else None
    if tid:
        return str(tid)
    default = os.getenv("KORISEC_DEFAULT_TENANT_ID", "").strip()
    return default or "default"