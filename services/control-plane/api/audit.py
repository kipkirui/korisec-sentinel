"""Audit & tenant routes (§20.9)."""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, Query

from deps import get_store

router = APIRouter()


@router.get("")
async def list_audit(
    store=Depends(get_store),
    correlation_id: Optional[str] = Query(None),
    action_type: Optional[str] = Query(None),
    limit: int = Query(100, le=1000),
):
    """Filter audit by time, correlation_id, agent, action type."""
    # Phase 0: return campaign events + recorded actions from the store.
    events = []
    for c in store.list_active():
        for e in store.events_for_campaign(c.campaign_id, limit=limit):
            events.append(
                {
                    "type": "event",
                    "correlation_id": e.correlation_id,
                    "source_agent": e.source_agent,
                    "timestamp": e.timestamp,
                    "event_type": e.event_type,
                }
            )
    return {
        "audit": events[:limit],
        "count": len(events),
        "filters": {"correlation_id": correlation_id, "action_type": action_type},
    }


@router.get("/export")
async def export_audit():
    """Stream NDJSON for SIEM forwarding."""
    return {"note": "NDJSON export endpoint (Phase 1: wire to append-only store)"}
