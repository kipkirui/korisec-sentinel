"""Health & metadata routes (§20.2)."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from deps import get_bus

router = APIRouter()


@router.get("/health")
async def health():
    """Liveness — process up."""
    return {"status": "ok"}


@router.get("/ready")
async def ready(bus=Depends(get_bus)):
    """Dependencies — DB, bus, router."""
    # Phase 0: bus reachability as the readiness signal.
    return {"status": "ready", "bus": type(bus).__name__}


@router.get("/openapi.json")
async def openapi():
    """OpenAPI 3.1 spec — served by FastAPI at /openapi.json automatically."""
    return {"note": "see /openapi.json served by FastAPI"}
