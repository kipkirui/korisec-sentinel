"""KoriSec ingest service — §20.3 event ingest.

Receives RawEvent POSTs and forwards them to the control plane /events endpoint.
In Phase 0 this is a thin pass-through; Phase 1 adds normalization, enrichment,
and rate limiting at the edge.
"""

from __future__ import annotations

import os

import httpx
from fastapi import FastAPI, Request, HTTPException, status

app = FastAPI(title="KoriSec Ingest", version="0.1.1")

CONTROL_PLANE = os.getenv("KORISEC_API_BASE", "http://control-plane:8080").rstrip("/")


def _api_key() -> str:
    key = os.getenv("KORISEC_API_KEY", "").strip()
    if key:
        return key
    path = os.getenv("KORISEC_API_KEY_FILE", "")
    if path:
        try:
            return open(path, encoding="utf-8").read().strip()
        except OSError:
            pass
    return ""


@app.post("/events")
async def ingest_event(request: Request):
    body = await request.json()
    headers = {}
    key = _api_key()
    if key:
        headers["Authorization"] = f"Bearer {key}"
    async with httpx.AsyncClient() as client:
        resp = await client.post(
            f"{CONTROL_PLANE}/events",
            json=body,
            headers=headers,
            timeout=10.0,
        )
    if resp.status_code >= 400:
        raise HTTPException(status_code=resp.status_code, detail=resp.text)
    return resp.json()


@app.get("/health")
async def health():
    return {"status": "ok"}
