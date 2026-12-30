"""Campaign routes (§20.4)."""

from __future__ import annotations

from typing import Any, List, Optional

from fastapi import APIRouter, Depends, HTTPException, status, Query

from deps import get_store
from pkg.core.models import AttackCampaign
from pkg.core.validation import SchemaError, validate_instance

router = APIRouter()


@router.get("", response_model=dict[str, Any])
async def list_campaigns(
    store=Depends(get_store),
    status: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    limit: int = Query(50, le=500),
):
    campaigns = [c for c in store.list_active()] if status in (None, "active") else []
    # Phase 0: in-memory store; filter client-side.
    result = []
    for c in campaigns:
        d = c.model_dump(mode="json", exclude_none=True)
        if severity and d.get("severity") != severity:
            continue
        result.append(d)
    return {"campaigns": result[:limit], "count": len(result)}


@router.get("/{campaign_id}")
async def get_campaign(campaign_id: str, store=Depends(get_store)):
    campaign = store.get(campaign_id)
    if campaign is None:
        raise HTTPException(status_code=404, detail="campaign not found")
    return campaign.model_dump(mode="json", exclude_none=True)


@router.patch("/{campaign_id}")
async def patch_campaign(
    campaign_id: str,
    body: dict[str, Any],
    store=Depends(get_store),
):
    campaign = store.get(campaign_id)
    if campaign is None:
        raise HTTPException(status_code=404, detail="campaign not found")

    # Allowed operator fields (§20.4): status, ticket id.
    if "status" in body:
        campaign.status = body["status"]  # type: ignore[assignment]
    store.save(campaign)
    return campaign.model_dump(mode="json", exclude_none=True)


@router.get("/{campaign_id}/timeline")
async def campaign_timeline(campaign_id: str, store=Depends(get_store)):
    if store.get(campaign_id) is None:
        raise HTTPException(status_code=404, detail="campaign not found")
    events = store.events_for_campaign(campaign_id)
    return {
        "campaign_id": campaign_id,
        "events": [e.model_dump(mode="json", exclude_none=True) for e in events],
        "count": len(events),
    }
