"""Operator-hosted model gateway — platform API key never leaves the server."""

from __future__ import annotations

import os
from typing import Any, Optional

from pkg.auth.env_secrets import read_secret
from pkg.billing.entitlements import hosted_models_enabled
from pkg.llm.provider_store import OPENROUTER_BASE_URL, OPENROUTER_DEFAULT_MODEL
from pkg.llm.usage_ledger import check_request_allowed, record_usage

HOSTED_PROVIDER_ID = "korisec_hosted"

_PLATFORM_KEY: Optional[str] = None


def cloud_mode() -> bool:
    return os.getenv("KORISEC_CLOUD_MODE", "").strip().lower() in {"1", "true", "yes"}


def platform_openrouter_configured() -> bool:
    return bool(_platform_api_key())


def _platform_api_key() -> str:
    global _PLATFORM_KEY
    if _PLATFORM_KEY is None:
        _PLATFORM_KEY = (
            read_secret("KORISEC_PLATFORM_LLM_API_KEY")
            or read_secret("OPENROUTER_API_KEY")
            or ""
        ).strip()
    return _PLATFORM_KEY


def hosted_provider_public(*, model: str | None = None) -> dict[str, Any]:
    """Dashboard-safe provider row — no secrets."""
    return {
        "id": HOSTED_PROVIDER_ID,
        "label": "KoriSec hosted models",
        "category": "gateway",
        "models": [model or OPENROUTER_DEFAULT_MODEL],
        "capability_tags": ["code", "security_analysis", "tool_use", "fast"],
        "fallbacks": [],
        "status": "connected" if platform_openrouter_configured() else "disconnected",
        "source": "hosted",
        "key_visible": False,
    }


def authorize_hosted_call(
    tenant_id: str,
    *,
    estimated_tokens: int = 4096,
    model: str | None = None,
    service: str = "unknown",
    action_id: str | None = None,
    campaign_id: str | None = None,
    correlation_id: str | None = None,
) -> dict[str, Any]:
    """Validate entitlement + quotas; return routing metadata (no API key)."""
    if not hosted_models_enabled(tenant_id=tenant_id):
        raise PermissionError("Hosted models are not included on your plan")
    if not platform_openrouter_configured():
        raise RuntimeError("Hosted model routing is not configured on this control plane")
    check_request_allowed(
        tenant_id,
        estimated_tokens=estimated_tokens,
        service=service,
        action_id=action_id,
        campaign_id=campaign_id,
        correlation_id=correlation_id,
        model=model,
    )
    return {
        "provider": HOSTED_PROVIDER_ID,
        "gateway": "openrouter",
        "base_url": OPENROUTER_BASE_URL,
        "model": model or OPENROUTER_DEFAULT_MODEL,
        "auth": "platform",
    }


def server_authorization_header() -> dict[str, str]:
    """HTTP headers for server-side outbound calls only — never return via HTTP API."""
    key = _platform_api_key()
    if not key:
        raise RuntimeError("Platform LLM key is not configured")
    return {
        "Authorization": f"Bearer {key}",
        "HTTP-Referer": os.getenv("KORISEC_OPENROUTER_REFERER", "https://korisec.cloud"),
        "X-Title": os.getenv("KORISEC_OPENROUTER_APP_TITLE", "KoriSec Cloud"),
    }


def report_hosted_usage(
    tenant_id: str,
    *,
    tokens_in: int,
    tokens_out: int,
    model: str | None = None,
    service: str = "unknown",
    action_id: str | None = None,
    campaign_id: str | None = None,
    correlation_id: str | None = None,
    meta: dict | None = None,
) -> dict[str, Any]:
    if not hosted_models_enabled(tenant_id=tenant_id):
        raise PermissionError("Hosted models are not enabled for this tenant")
    return record_usage(
        tenant_id,
        tokens_in=tokens_in,
        tokens_out=tokens_out,
        model=model,
        provider=HOSTED_PROVIDER_ID,
        service=service,
        action_id=action_id,
        campaign_id=campaign_id,
        correlation_id=correlation_id,
        meta=meta,
        apply_hosted_limits=True,
    )