"""KoriSec ingest service — §20.3 event ingest.

Receives RawEvent POSTs and forwards them to the control plane /events endpoint.
In Phase 0 this is a thin pass-through; Phase 1 adds normalization, enrichment,
and rate limiting at the edge.
"""

from __future__ import annotations

import os
import httpx
from fastapi import FastAPI, Request, HTTPException, status

app = FastAPI(title="KoriSec Ingest", version="0.1.0")

CONTROL_PLANE = os.getenv("KORISEC_API_BASE", "http://control-plane:8080")


@app.post("/events")
async def ingest_event(request: Request):
    body = await request.json()
    async with httpx.AsyncClient() as client:
        resp = await client.post(
            f"{CONTROL_PLANE}/events",
            json=body,
            timeout=10.0,
        )
    if resp.status_code >= 400:
        raise HTTPException(status_code=resp.status_code, detail=resp.text)
    return resp.json()


@app.get("/health")
async def health():
    return {"status": "ok"}
