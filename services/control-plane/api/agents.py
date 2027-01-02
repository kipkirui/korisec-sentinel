"""Agent registry & kill-switch routes (§20.7).

Phase 1 security gate (§21.7):
  * Mutating endpoints require a Bearer API key (§20 auth)
  * Kill-switch activation/resume is audited (§13.5)
"""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, status

from deps import get_audit
from api.auth_deps import require_automation, require_admin, require_dashboard_user

router = APIRouter()

# Phase 0 in-memory agent registry; Phase 1 uses heartbeats + DB persistence.
_agents: dict[str, dict[str, Any]] = {}
_kill_switch = False


@router.get("")
async def list_agents(user: dict = Depends(require_dashboard_user)):
    """Registered workers, role, last heartbeat."""
    tenant_id = str(user.get("tenant_id") or user["id"])
    watchers = []
    try:
        from pkg.sites.store import get_site_store

        for site in get_site_store().list_sites(tenant_id):
            watchers.append(
                {
                    "agent_id": site["site_id"],
                    "role": "watcher",
                    "status": "online" if site.get("watcher_status") == "online" else site.get("watcher_status") or "pending",
                    "last_heartbeat": site.get("last_seen"),
                    "hostname": site.get("hostname"),
                }
            )
    except Exception:
        watchers = []
    agents = list(_agents.values()) + watchers
    return {"agents": agents, "count": len(agents)}


@router.post("/register")
async def register_agent(
    body: dict[str, Any],
    audit=Depends(get_audit),
    _key=Depends(require_automation),
):
    """Register an agent worker. Requires automation scope."""
    from pkg.core.identifiers import new_uuid
    from pkg.audit.writer import AuditEntry

    role = body.get("role", "worker")
    agent_id = body.get("agent_id")
    if not agent_id:
        agent_id = str(new_uuid())
    _agents[agent_id] = {
        "agent_id": agent_id,
        "role": role,
        "last_heartbeat": body.get("last_heartbeat"),
        "status": "active",
    }

    audit.write(
        AuditEntry(
            id=str(new_uuid()),
            timestamp=now_iso(),
            actor=body.get("source_agent", "system"),
            action="agent.register",
            target=agent_id,
            result="registered",
            details={"role": role},
        )
    )
    return _agents[agent_id]


@router.post("/kill-switch")
async def kill_switch(
    audit=Depends(get_audit),
    _key=Depends(require_admin),
):
    """Emergency: freeze autonomous external actions. Requires ``*`` scope."""
    global _kill_switch
    _kill_switch = True

    from pkg.core.identifiers import new_uuid
    from pkg.audit.writer import AuditEntry

    audit.write(
        AuditEntry(
            id=str(new_uuid()),
            timestamp=now_iso(),
            actor="admin",
            action="kill_switch.activate",
            target="system",
            result="activated",
            details={"reason": "emergency"},
        )
    )
    return {"kill_switch": True, "status": "all autonomous actions frozen"}


@router.delete("/kill-switch")
async def resume(
    audit=Depends(get_audit),
    _key=Depends(require_admin),
):
    """Resume (requires admin + optional second approver). Requires ``*`` scope."""
    global _kill_switch
    _kill_switch = False

    from pkg.core.identifiers import new_uuid
    from pkg.audit.writer import AuditEntry

    audit.write(
        AuditEntry(
            id=str(new_uuid()),
            timestamp=now_iso(),
            actor="admin",
            action="kill_switch.resume",
            target="system",
            result="resumed",
            details={"reason": "manual_clear"},
        )
    )
    return {"kill_switch": False, "status": "autonomous actions resumed"}
