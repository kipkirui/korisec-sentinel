"""Tenant-safe provider listings for dashboard vs automation."""

from __future__ import annotations

from typing import Any, Optional

from pkg.billing.entitlements import hosted_models_enabled
from pkg.llm.hosted_gateway import HOSTED_PROVIDER_ID, cloud_mode, hosted_provider_public
from pkg.llm.provider_store import LLMProviderStore


def list_providers_for_identity(
    store: LLMProviderStore,
    *,
    user: Optional[dict[str, Any]] = None,
) -> list[dict[str, Any]]:
    tenant_id = (user or {}).get("tenant_id") or (user or {}).get("id")
    hosted = hosted_models_enabled(tenant_id=tenant_id) if tenant_id else False

    out: list[dict[str, Any]] = []
    for row in store.list_public():
        pid = row.get("id")
        source = row.get("source")
        if cloud_mode() and pid == "openrouter" and source == "env":
            continue
        if pid == HOSTED_PROVIDER_ID:
            continue
        out.append(row)

    if hosted:
        out.insert(
            0,
            hosted_provider_public(
                model=(out[0].get("models") or [None])[0] if out else None
            ),
        )
    return out