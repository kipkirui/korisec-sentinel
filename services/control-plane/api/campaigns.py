"""Campaign routes (§20.4).

Phase 1 security gate (§21.7):
  * Mutating endpoints require a Bearer API key (§20 auth)
  * Campaign lifecycle events are audited (§16)
"""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, status, Query

from deps import get_store, get_auth, get_audit
from api.auth_deps import require_automation
from pkg.core.identifiers import new_uuid, now_iso
from pkg.core.models import AttackCampaign
from pkg.core.validation import SchemaError, validate_instance

router = APIRouter()


def _audit_campaign(
    audit,
    campaign: AttackCampaign,
    action: str,
    actor: str,
    result: str,
    details: Optional[dict[str, Any]] = None,
) -> None:
    """Write a campaign lifecycle event to the audit store."""
    from pkg.core.identifiers import new_uuid
    from pkg.audit.writer import AuditEntry

    audit.write(
        AuditEntry(
            id=new_uuid(),
            timestamp=now_iso(),
            actor=actor,
            action=action,
            target=campaign.campaign_id,
            result=result,
            correlation_id=campaign.correlation_id,
            details={
                "severity": campaign.severity,
                "status": campaign.status,
                "tactics": campaign.tactics,
                **(details or {}),
            },
        )
    )


@router.get("", response_model=dict[str, Any])
async def list_campaigns(
    store=Depends(get_store),
    status: Optional[str] = Query(None),
    severity: Optional[str] = Query(None),
    limit: int = Query(50, le=500),
):
    campaigns = [c for c in store.list_active()] if status in (None, "active") else []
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
    audit=Depends(get_audit),
    _key=Depends(require_automation),
):
    """Operator updates a campaign (§20.4): status, notes, ticket id.

    Requires Bearer API key with ``automation`` scope.
    """
    campaign = store.get(campaign_id)
    if campaign is None:
        raise HTTPException(status_code=404, detail="campaign not found")

    # Allowed operator fields (§20.4): status, ticket id.
    if "status" in body:
        campaign.status = body["status"]  # type: ignore[assignment]
    store.save(campaign)

    # Audit the operator update.
    from pkg.core.identifiers import new_uuid
    from pkg.audit.writer import AuditEntry

    audit.write(
        AuditEntry(
            id=new_uuid(),
            timestamp=now_iso(),
            actor=body.get("source_agent", "operator"),
            action="campaign.update",
            target=campaign_id,
            result="updated",
            correlation_id=campaign.correlation_id,
            details={
                "new_status": campaign.status,
                "changed_fields": list(body.keys()),
            },
        )
    )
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
