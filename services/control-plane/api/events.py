"""Event ingest routes (§20.3).

Sensors and integrations POST RawEvent (validated against schemas/raw-event.json)
to the bus via pkg.bus.publish_validated — the §21.7 Phase 0 gate.
"""

from __future__ import annotations

from typing import Any, List

from fastapi import APIRouter, Depends, HTTPException, status

from deps import get_bus, get_store
from pkg.core.bus import Event
from pkg.core.models import RawEvent
from pkg.core.validation import SchemaError
from pkg.bus import publish_validated

router = APIRouter()


@router.post("", status_code=status.HTTP_202_ACCEPTED)
async def ingest_event(body: dict[str, Any], bus=Depends(get_bus), store=Depends(get_store)):
    """Single RawEvent — validated against the schema before publishing."""
    try:
        event = RawEvent(**body)
    except Exception as exc:  # pydantic validation
        raise HTTPException(status_code=400, detail=f"invalid RawEvent: {exc}") from exc

    bus_event = Event(topic="raw.events", payload=event.model_dump(mode="json", exclude_none=True))
    try:
        msg_id = publish_validated(bus, bus_event)
    except SchemaError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    # Mirror into short-term memory so campaigns can correlate.
    store.append_event(event)
    return {"accepted": True, "message_id": msg_id, "event_id": event.id}


@router.post("/batch", status_code=status.HTTP_202_ACCEPTED)
async def ingest_batch(body: List[dict[str, Any]], bus=Depends(get_bus), store=Depends(get_store)):
    """Array of events (max size configurable)."""
    if len(body) > 1000:
        raise HTTPException(status_code=400, detail="batch exceeds max size (1000)")

    accepted: list[dict[str, str]] = []
    for raw in body:
        try:
            event = RawEvent(**raw)
        except Exception as exc:
            raise HTTPException(
                status_code=400, detail=f"invalid RawEvent at index {len(accepted)}: {exc}"
            ) from exc
        bus_event = Event(topic="raw.events", payload=event.model_dump(mode="json", exclude_none=True))
        try:
            msg_id = publish_validated(bus, bus_event)
        except SchemaError as exc:
            raise HTTPException(status_code=422, detail=str(exc)) from exc
        store.append_event(event)
        accepted.append({"event_id": event.id, "message_id": msg_id})

    return {"accepted": len(accepted), "events": accepted}
