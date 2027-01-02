"""KoriSec control plane service — §20 API surface.

FastAPI application exposing the operator/automation boundary:
health, event ingest, campaigns, defense actions, policy/Fight Mode,
agent registry/kill-switch, audit, and SSE streams.

Agent-to-agent traffic uses the event bus (pkg.bus); this HTTP API is for
query, control, ingest, and audit (§20).
"""

from __future__ import annotations

import asyncio
import os
from pathlib import Path

from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import RedirectResponse

from api import health, events, campaigns, actions, policy, agents, audit, stream, code, auth, llm, sites, alerts, repos
from deps import bootstrap, teardown
from pkg.core.commerce import cloud_commerce_enabled

try:
    from dotenv import load_dotenv

    load_dotenv(Path("/opt/korisec/cloud.env"), override=False)
except Exception:
    pass


async def _recover_loop() -> None:
    from pkg.detect.recover import tick_sites

    while True:
        await asyncio.sleep(30)
        try:
            tick_sites()
        except Exception:
            pass


@asynccontextmanager
async def lifespan(app: FastAPI):
    await bootstrap()
    recover = asyncio.create_task(_recover_loop())
    yield
    recover.cancel()
    try:
        await recover
    except asyncio.CancelledError:
        pass
    await teardown()


app = FastAPI(
    title="KoriSec Control Plane",
    version="0.1.2",
    description="Defense Agentic Swarm control plane (§20 API surface)",
    lifespan=lifespan,
)

# CORS for optional Cloud UI (separate origin). Self-host default is engine UI only.
# Cloud overlay sets KORISEC_CORS_ORIGINS to marketing/dashboard origins (e.g. :9091).
_cors_origins = [
    o.strip()
    for o in os.getenv(
        "KORISEC_CORS_ORIGINS",
        "http://localhost:8088,http://127.0.0.1:8088,http://localhost:9090,http://127.0.0.1:9090",
    ).split(",")
    if o.strip()
]
app.add_middleware(
    CORSMiddleware,
    allow_origins=_cors_origins if _cors_origins else ["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Route mounts — each module exposes a `router` (fastapi.APIRouter).
app.include_router(health.router, tags=["health"])
app.include_router(events.router, prefix="/events", tags=["event ingest"])
app.include_router(sites.router, prefix="/sites", tags=["protected sites"])
app.include_router(repos.router, prefix="/repos", tags=["repositories"])
app.include_router(alerts.router, prefix="/alerts", tags=["alerts"])
app.include_router(campaigns.router, prefix="/campaigns", tags=["campaigns"])
app.include_router(actions.router, prefix="/actions", tags=["defense actions"])
app.include_router(policy.router, prefix="", tags=["policy & fight mode"])
app.include_router(agents.router, prefix="/agents", tags=["agents"])
app.include_router(audit.router, prefix="/audit", tags=["audit"])
app.include_router(stream.router, prefix="/stream", tags=["streams"])
app.include_router(auth.router, prefix="/auth", tags=["auth"])


@app.get("/api/auth/google/callback")
async def legacy_google_callback(request: Request):
    """Keep the Google OAuth redirect URI already registered for api.korisec.com."""
    qs = request.url.query
    target = "/auth/google/callback"
    if qs:
        target = f"{target}?{qs}"
    return RedirectResponse(target, status_code=307)
if cloud_commerce_enabled():
    from api import billing

    app.include_router(billing.router)
app.include_router(llm.router, prefix="/llm", tags=["llm"])

# OpenAPI is served automatically at /openapi.json (§20.2).


@app.get("/version", tags=["health"])
async def version():
    from pkg.core import __version__

    return {"version": __version__, "schema_bundle_version": "0.1.0"}
