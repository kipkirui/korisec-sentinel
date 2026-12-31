"""LLM provider registry and routing audit (§12, §20)."""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field

from api.auth_deps import require_admin, require_automation
from deps import get_llm_router, get_llm_store, refresh_llm_router

router = APIRouter()


class ProviderBody(BaseModel):
    provider: str
    api_key: str = ""
    model: str = ""
    capability_tags: list[str] = Field(default_factory=list)
    fallbacks: list[str] = Field(default_factory=list)


@router.get("/providers")
async def list_providers(_key=Depends(require_automation)):
    """List configured model providers (secrets redacted)."""
    store = get_llm_store()
    return {"providers": store.list_public()}


@router.post("/providers", status_code=status.HTTP_201_CREATED)
async def connect_provider(body: ProviderBody, _key=Depends(require_admin)):
    """Register or update a provider API key (stored encrypted when master key set)."""
    store = get_llm_store()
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
    try:
        if not store.delete(provider_id):
            raise HTTPException(status_code=404, detail="provider not connected")
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc))
    refresh_llm_router()
    return {"status": "disconnected", "provider": provider_id}


@router.get("/routes")
async def llm_routes(limit: int = 10, _key=Depends(require_automation)):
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