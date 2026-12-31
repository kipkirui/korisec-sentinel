"""LLM provider registry and routing audit (§12, §20)."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from api.auth_deps import automation_context, require_admin, require_dashboard_user
from deps import get_llm_router, get_llm_store, refresh_llm_router
from pkg.billing.entitlements import entitlement_summary, hosted_models_enabled
from pkg.llm.hosted_gateway import (
    HOSTED_PROVIDER_ID,
    authorize_hosted_call,
    platform_openrouter_configured,
    report_hosted_usage,
)
from pkg.llm.provider_views import list_providers_for_identity
from pkg.llm.usage_ledger import usage_summary

router = APIRouter()


class ProviderBody(BaseModel):
    provider: str
    api_key: str = ""
    model: str = ""
    capability_tags: list[str] = Field(default_factory=list)
    fallbacks: list[str] = Field(default_factory=list)


@router.get("/providers")
async def list_providers(ctx=Depends(automation_context)):
    """List configured model providers (secrets never included)."""
    store = get_llm_store()
    user = ctx.get("user")
    return {
        "providers": list_providers_for_identity(store, user=user),
        "entitlements": entitlement_summary(user_id=user["id"]) if user else None,
    }


@router.post("/providers", status_code=status.HTTP_201_CREATED)
async def connect_provider(body: ProviderBody, _key=Depends(require_admin)):
    """Register or update a provider API key (stored encrypted when master key set)."""
    store = get_llm_store()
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
    refresh_llm_router()
    return {"provider": pub}


@router.delete("/providers/{provider_id}")
async def disconnect_provider(provider_id: str, _key=Depends(require_admin)):
    store = get_llm_store()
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
    refresh_llm_router()
    return {"status": "disconnected", "provider": provider_id}


class HostedAuthorizeBody(BaseModel):
    tenant_id: str
    estimated_tokens: int = Field(default=4096, ge=1, le=200_000)
    model: str = ""


class UsageReportBody(BaseModel):
    tenant_id: str
    tokens_in: int = Field(default=0, ge=0)
    tokens_out: int = Field(default=0, ge=0)
    model: str = ""
    provider: str = "korisec_hosted"


@router.get("/usage")
async def llm_usage(user: dict = Depends(require_dashboard_user)):
    """Hosted-model usage for the signed-in tenant (Cloud + AI)."""
    if not hosted_models_enabled(tenant_id=user.get("tenant_id") or user["id"]):
        return {
            "hosted_models": False,
            "detail": "Usage metering applies to Cloud + AI plans only",
        }
    tid = user.get("tenant_id") or user["id"]
    return {"hosted_models": True, "usage": usage_summary(tid)}


@router.post("/hosted/authorize")
async def hosted_authorize(body: HostedAuthorizeBody, ctx=Depends(automation_context)):
    """Pre-flight for agent workers — returns routing metadata, never an API key."""
    user = ctx.get("user")
    if user is not None:
        expected = user.get("tenant_id") or user["id"]
        if body.tenant_id != expected:
            raise HTTPException(status_code=403, detail="tenant mismatch")
    try:
        meta = authorize_hosted_call(
            body.tenant_id,
            estimated_tokens=body.estimated_tokens,
            model=body.model or None,
        )
    except PermissionError as exc:
        raise HTTPException(status_code=403, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=429, detail=str(exc)) from exc
    except RuntimeError as exc:
        raise HTTPException(status_code=503, detail=str(exc)) from exc
    if not platform_openrouter_configured():
        raise HTTPException(status_code=503, detail="Hosted routing unavailable")
    return {"status": "ok", "routing": meta}


@router.post("/usage/report")
async def usage_report(body: UsageReportBody, ctx=Depends(automation_context)):
    """Record token usage after a hosted inference (agents / workers)."""
    user = ctx.get("user")
    if user is not None:
        expected = user.get("tenant_id") or user["id"]
        if body.tenant_id != expected:
            raise HTTPException(status_code=403, detail="tenant mismatch")
    if body.provider != HOSTED_PROVIDER_ID:
        raise HTTPException(status_code=400, detail="Only hosted usage is metered here")
    try:
        summary = report_hosted_usage(
            body.tenant_id,
            tokens_in=body.tokens_in,
            tokens_out=body.tokens_out,
            model=body.model or None,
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