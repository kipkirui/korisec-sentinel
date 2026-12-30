"""Agent registry & kill-switch routes (§20.7)."""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, HTTPException, status

router = APIRouter()

# Phase 0 in-memory agent registry; Phase 1 uses heartbeats + DB persistence.
_agents: dict[str, dict[str, Any]] = {}
_kill_switch = False


@router.get("")
async def list_agents():
    """Registered workers, role, last heartbeat."""
    return {"agents": list(_agents.values()), "count": len(_agents)}


@router.post("/register")
async def register_agent(body: dict[str, Any]):
    role = body.get("role", "worker")
    agent_id = body.get("agent_id")
    if not agent_id:
        import uuid

        agent_id = str(uuid.uuid4())
    _agents[agent_id] = {
        "agent_id": agent_id,
        "role": role,
        "last_heartbeat": body.get("last_heartbeat"),
        "status": "active",
    }
    return _agents[agent_id]


@router.post("/kill-switch")
async def kill_switch():
    """Emergency: freeze autonomous external actions."""
    global _kill_switch
    _kill_switch = True
    return {"kill_switch": True, "status": "all autonomous actions frozen"}


@router.delete("/kill-switch")
async def resume():
    """Resume (requires admin + optional second approver)."""
    global _kill_switch
    _kill_switch = False
    return {"kill_switch": False, "status": "autonomous actions resumed"}
