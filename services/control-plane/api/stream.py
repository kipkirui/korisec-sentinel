"""Real-time subscriptions (§20.10): SSE campaign + action streams."""

from __future__ import annotations

import asyncio
import json
from typing import Any

from fastapi import APIRouter, Depends

from sse_starlette.sse import EventSourceResponse

from deps import get_store

router = APIRouter()


@router.get("/campaigns")
async def stream_campaigns(store=Depends(get_store)):
    """SSE: campaign create/update events."""

    async def event_generator():
        last_count = 0
        while True:
            campaigns = store.list_active()
            if len(campaigns) != last_count:
                payload: dict[str, Any] = {
                    "type": "campaign.update",
                    "count": len(campaigns),
                    "campaigns": [c.campaign_id for c in campaigns],
                }
                yield json.dumps(payload)
                last_count = len(campaigns)
            await asyncio.sleep(2)

    return EventSourceResponse(event_generator())


@router.get("/actions")
async def stream_actions():
    """SSE: pending approvals."""

    async def event_generator():
        yield json.dumps({"type": "actions.initial", "pending": 0})
        while True:
            await asyncio.sleep(5)

    return EventSourceResponse(event_generator())
