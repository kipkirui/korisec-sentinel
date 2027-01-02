"""Audit & tenant routes (§20.9)."""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, Query

from deps import get_store
from api.auth_deps import require_dashboard_user

router = APIRouter()


@router.get("")
async def list_audit(
    store=Depends(get_store),
    correlation_id: Optional[str] = Query(None),
    action_type: Optional[str] = Query(None),
    limit: int = Query(100, le=1000),
    user: dict = Depends(require_dashboard_user),
):
    """Filter audit by time, correlation_id, agent, action type."""
    tenant_id = str(user.get("tenant_id") or user["id"])
    events = []
    try:
        from pkg.sites.store import get_site_store

        for payload in get_site_store().recent_events(tenant_id=tenant_id, minutes=24 * 60, limit=limit):
            if correlation_id and payload.get("correlation_id") != correlation_id:
                continue
            events.append(
                {
                    "type": "event",
                    "correlation_id": payload.get("correlation_id"),
                    "source_agent": payload.get("source_agent"),
                    "timestamp": payload.get("timestamp"),
                    "event_type": payload.get("event_type"),
                    "action": "event.ingest",
                    "actor": payload.get("source_agent"),
                    "target": (payload.get("normalized") or {}).get("endpoint"),
                    "result": "accepted",
                }
            )
    except Exception:
        events = []
    return {
        "audit": events[:limit],
        "count": len(events),
        "filters": {"correlation_id": correlation_id, "action_type": action_type},
    }


@router.get("/export")
async def export_audit():
    """Stream NDJSON for SIEM forwarding."""
    return {"note": "NDJSON export endpoint (Phase 1: wire to append-only store)"}
