"""LLM provider registry and routing audit (§12, §20)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from api.auth_deps import automation_context, enforce_tenant_scope, require_dashboard_user
from api.commerce_guard import require_cloud_commerce
from pkg.core.commerce import cloud_commerce_enabled
from deps import get_audit, get_llm_router, get_llm_store, refresh_llm_router
from pkg.core.identifiers import new_correlation_id, new_uuid, now_iso
from pkg.llm.key_security import resolve_tenant_id
from pkg.billing.entitlements import entitlement_summary, hosted_models_enabled
from pkg.llm.hosted_gateway import (
    HOSTED_PROVIDER_ID,
    authorize_hosted_call,
    platform_openrouter_configured,
    report_hosted_usage,
)
from pkg.llm.provider_views import list_providers_for_identity
from pkg.llm.usage_ledger import (
    _reason_code,
    denial_context,
    get_usage_store,
    list_usage_events,
    record_usage,
    usage_summary,
)

router = APIRouter()


def _audit_provider(*, actor: str, action: str, tenant_id: str, provider_id: str, result: str) -> None:
    from pkg.audit.writer import AuditEntry

    get_audit().write(
        AuditEntry(
            id=new_uuid(),
            timestamp=now_iso(),
            correlation_id=new_correlation_id(),
            actor=actor,
            action=action,
            target=provider_id,
            result=result,
            details={"tenant_id": tenant_id},
        )
    )


class ProviderBody(BaseModel):
    provider: str
    api_key: str = ""
    model: str = ""
    capability_tags: list[str] = Field(default_factory=list)
    fallbacks: list[str] = Field(default_factory=list)


@router.get("/providers")
async def list_providers(ctx=Depends(automation_context)):
    """List configured model providers (secrets never included)."""
    user = ctx.get("user")
    tenant_id = resolve_tenant_id(user=user, api_key=ctx.get("api_key"))
    store = get_llm_store(tenant_id)
    return {
        "providers": list_providers_for_identity(store, user=user),
        "entitlements": (
            entitlement_summary(user_id=user["id"]) if user and cloud_commerce_enabled() else None
        ),
        "tenant_id": tenant_id,
    }


@router.post("/providers", status_code=status.HTTP_201_CREATED)
async def connect_provider(body: ProviderBody, ctx=Depends(automation_context)):
    """Register or update a provider API key (encrypted at rest; never returned)."""
    api_key = ctx.get("api_key")
    if not api_key.has_scope("*"):
        raise HTTPException(status_code=403, detail="admin scope required to manage provider keys")
    user = ctx.get("user")
    tenant_id = resolve_tenant_id(user=user, api_key=api_key)
    actor = user["email"] if user else getattr(api_key, "label", "automation")
    store = get_llm_store(tenant_id)
    if body.provider == HOSTED_PROVIDER_ID:
        raise HTTPException(
            status_code=400,
            detail="Hosted models are provisioned by your plan — not manually connectable",
        )
    if body.provider == "ollama":
        if not body.api_key and not body.model:
            raise HTTPException(status_code=400, detail="Ollama requires base URL in api_key field")
    elif not body.api_key:
        raise HTTPException(status_code=400, detail="api_key is required for this provider")
    try:
        pub = store.upsert(
            body.provider,
            api_key=body.api_key,
            model=body.model,
            capability_tags=body.capability_tags,
            fallbacks=body.fallbacks,
        )
    except KeyError:
        raise HTTPException(status_code=400, detail=f"unknown provider: {body.provider}")
    except RuntimeError as exc:
        raise HTTPException(status_code=500, detail=str(exc))
    _audit_provider(
        actor=actor,
        action="llm.provider.connected",
        tenant_id=tenant_id,
        provider_id=body.provider,
        result="ok",
    )
    refresh_llm_router(tenant_id)
    return {"provider": pub, "tenant_id": tenant_id}


@router.delete("/providers/{provider_id}")
async def disconnect_provider(provider_id: str, ctx=Depends(automation_context)):
    api_key = ctx.get("api_key")
    if not api_key.has_scope("*"):
        raise HTTPException(status_code=403, detail="admin scope required to manage provider keys")
    user = ctx.get("user")
    tenant_id = resolve_tenant_id(user=user, api_key=api_key)
    actor = user["email"] if user else getattr(api_key, "label", "automation")
    store = get_llm_store(tenant_id)
    if provider_id == HOSTED_PROVIDER_ID:
        raise HTTPException(
            status_code=400,
            detail="Hosted models cannot be disconnected — upgrade/downgrade via Billing",
        )
    try:
        if not store.delete(provider_id):
            raise HTTPException(status_code=404, detail="provider not connected")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    _audit_provider(
        actor=actor,
        action="llm.provider.disconnected",
        tenant_id=tenant_id,
        provider_id=provider_id,
        result="ok",
    )
    refresh_llm_router(tenant_id)
    return {"status": "disconnected", "provider": provider_id, "tenant_id": tenant_id}


class HostedAuthorizeBody(BaseModel):
    tenant_id: str
    estimated_tokens: int = Field(default=4096, ge=1, le=200_000)
    model: str = ""
    service: str = "unknown"
    action_id: str = ""
    campaign_id: str = ""
    correlation_id: str = ""


class UsageReportBody(BaseModel):
    tenant_id: str
    tokens_in: int = Field(default=0, ge=0)
    tokens_out: int = Field(default=0, ge=0)
    model: str = ""
    provider: str = "korisec_hosted"
    service: str = "unknown"
    action_id: str = ""
    campaign_id: str = ""
    correlation_id: str = ""


@router.get("/usage")
async def llm_usage(user: dict = Depends(require_dashboard_user)):
    """Model usage audit for Cloud BYOK and Cloud + AI tenants."""
    require_cloud_commerce()
    tid = user.get("tenant_id") or user["id"]
    hosted = hosted_models_enabled(tenant_id=tid)
    store = get_usage_store()
    summary = usage_summary(tid, hosted=hosted)
    return {
        "hosted_models": hosted,
        "usage_audit": True,
        "mode": "hosted" if hosted else "byok",
        "usage": summary,
        "top_consumers": store.top_consumers(tid, month=summary.get("period"), limit=8),
        "audit_url": "/dashboard/usage.html",
    }


@router.get("/usage/events")
async def llm_usage_events(
    user: dict = Depends(require_dashboard_user),
    service: str = "",
    action_id: str = "",
    campaign_id: str = "",
    event_type: str = "",
    date_from: str = "",
    date_to: str = "",
    limit: int = 50,
    offset: int = 0,
):
    require_cloud_commerce()
    tid = user.get("tenant_id") or user["id"]
    return list_usage_events(
        tid,
        service=service or None,
        action_id=action_id or None,
        campaign_id=campaign_id or None,
        event_type=event_type or None,
        date_from=date_from or None,
        date_to=date_to or None,
        limit=min(max(limit, 1), 200),
        offset=max(offset, 0),
    )


@router.get("/usage/services")
async def llm_usage_services(user: dict = Depends(require_dashboard_user)):
    require_cloud_commerce()
    tid = user.get("tenant_id") or user["id"]
    hosted = hosted_models_enabled(tenant_id=tid)
    summary = usage_summary(tid, hosted=hosted)
    return {"services": get_usage_store().list_services(tid, month=summary.get("period"))}


@router.post("/hosted/authorize")
async def hosted_authorize(body: HostedAuthorizeBody, ctx=Depends(automation_context)):
    """Pre-flight for agent workers — returns routing metadata, never an API key."""
    require_cloud_commerce()
    enforce_tenant_scope(ctx, body.tenant_id)
    try:
        meta = authorize_hosted_call(
            body.tenant_id,
            estimated_tokens=body.estimated_tokens,
            model=body.model or None,
            service=body.service or "unknown",
            action_id=body.action_id or None,
            campaign_id=body.campaign_id or None,
            correlation_id=body.correlation_id or None,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=429,
            detail={
                "message": str(exc),
                "audit": denial_context(body.tenant_id, reason_code=_reason_code(str(exc))),
            },
        ) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    if not platform_openrouter_configured():
        raise HTTPException(status_code=503, detail="Hosted routing unavailable")
    return {"status": "ok", "routing": meta}


@router.post("/usage/report")
async def usage_report(body: UsageReportBody, ctx=Depends(automation_context)):
    """Record token usage after hosted or BYOK inference (agents / workers)."""
    require_cloud_commerce()
    enforce_tenant_scope(ctx, body.tenant_id)
    try:
        if body.provider == HOSTED_PROVIDER_ID:
            summary = report_hosted_usage(
                body.tenant_id,
                tokens_in=body.tokens_in,
                tokens_out=body.tokens_out,
                model=body.model or None,
                service=body.service or "unknown",
                action_id=body.action_id or None,
                campaign_id=body.campaign_id or None,
                correlation_id=body.correlation_id or None,
            )
        else:
            summary = record_usage(
                body.tenant_id,
                tokens_in=body.tokens_in,
                tokens_out=body.tokens_out,
                model=body.model or None,
                provider=body.provider or "byok",
                service=body.service or "unknown",
                action_id=body.action_id or None,
                campaign_id=body.campaign_id or None,
                correlation_id=body.correlation_id or None,
                apply_hosted_limits=False,
            )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    return {"status": "ok", "usage": summary}


@router.get("/routes")
async def llm_routes(limit: int = 10, ctx=Depends(automation_context)):
    """Last N LLM routing decisions."""
    router_inst = get_llm_router()
    decisions = router_inst.last_decisions(n=limit)
    return {
        "routes": [
            {
                "provider": d.provider,
                "category": d.category.value if hasattr(d.category, "value") else d.category,
                "model": d.model,
                "capability_tags": d.capability_tags,
                "reason": d.reason,
                "attempt": d.attempt,
                "timestamp": d.timestamp,
            }
            for d in decisions
        ]
    }