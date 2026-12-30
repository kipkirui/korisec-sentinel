"""Defense action routes (§20.5).

Actions flow through the policy engine before execution: auto actions proceed,
request_approval actions enter a pending queue for human approve/deny.
"""

from __future__ import annotations

from typing import Any, List, Optional

from fastapi import APIRouter, Depends, HTTPException, status

from deps import get_store, get_bus
from pkg.core.bus import Event
from pkg.core.models import DefenseAction, DefenseActionStatus
from pkg.policy import PolicyEngine, PolicyRule, AutonomyLevel

router = APIRouter()

# Phase 0 default policy (§13): broad blocks need approval, rate limits are auto.
_DEFAULT_RULES = [
    PolicyRule(action_type="ip_block", environment="prod", autonomy=AutonomyLevel.REQUEST_APPROVAL, max_scope="/24"),
    PolicyRule(action_type="cidr_block", environment="prod", autonomy=AutonomyLevel.DENY),
    PolicyRule(action_type="rate_limit_update", environment="*", autonomy=AutonomyLevel.AUTO),
    PolicyRule(action_type="honeypot_redirect", environment="*", autonomy=AutonomyLevel.AUTO),
    PolicyRule(action_type="session_invalidate", environment="*", autonomy=AutonomyLevel.REQUEST_APPROVAL),
    PolicyRule(action_type="waf_rule", environment="prod", autonomy=AutonomyLevel.REQUEST_APPROVAL),
    PolicyRule(action_type="fingerprint_block", environment="prod", autonomy=AutonomyLevel.REQUEST_APPROVAL),
]
_policy = PolicyEngine(rules=_DEFAULT_RULES)

# In-memory pending-action queue (Phase 0; Postgres audit store in Phase 1+).
_pending: dict[str, dict[str, Any]] = {}


@router.get("", response_model=dict[str, Any])
async def list_actions(status: Optional[str] = None):
    items = list(_pending.values())
    if status:
        items = [a for a in items if a["status"] == status]
    return {"actions": items, "count": len(items)}


@router.get("/{action_id}")
async def get_action(action_id: str):
    action = _pending.get(action_id)
    if action is None:
        raise HTTPException(status_code=404, detail="action not found")
    return action


@router.post("", status_code=status.HTTP_202_ACCEPTED)
async def create_action(body: dict[str, Any], store=Depends(get_store), bus=Depends(get_bus)):
    """Orchestrator submits a DefenseAction; policy decides auto vs approval."""
    try:
        action = DefenseAction(**body)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"invalid DefenseAction: {exc}") from exc

    decision = _policy.evaluate(
        action_type=action.action_type,
        environment="prod",
        role=body.get("source_agent", ""),
        scope=body.get("parameters", {}).get("cidr") or body.get("parameters", {}).get("ip"),
    )

    if not decision.allowed:
        action.status = DefenseActionStatus.failed  # denied by policy
    else:
        action.status = DefenseActionStatus.approved if decision.autonomy == AutonomyLevel.AUTO else DefenseActionStatus.pending
    action.requires_human_approval = decision.requires_approval
    store.record_action(action)

    entry = {
        "action_id": action.action_id,
        "campaign_id": action.campaign_id,
        "action_type": action.action_type,
        "parameters": action.parameters,
        "status": action.status,
        "requires_human_approval": action.requires_human_approval,
        "reason": decision.reason,
        "fight_mode": decision.fight_mode,
    }
    _pending[action.action_id] = entry

    # Publish to the bus so agents can pick up auto-approved actions.
    bus_event = Event(topic="defense.actions", payload=action.model_dump(mode="json", exclude_none=True))
    from pkg.bus import publish_validated

    try:
        publish_validated(bus, bus_event)
    except Exception:
        pass  # bus best-effort for Phase 0

    return entry


@router.post("/{action_id}/approve")
async def approve_action(action_id: str, body: Optional[dict[str, Any]] = None):
    action = _pending.get(action_id)
    if action is None:
        raise HTTPException(status_code=404, detail="action not found")
    if action["status"] != "pending":
        raise HTTPException(status_code=409, detail=f"action already {action['status']}")
    action["status"] = "approved"
    action["approved_by"] = (body or {}).get("comment", "operator")
    return action


@router.post("/{action_id}/deny")
async def deny_action(action_id: str, body: dict[str, Any]):
    action = _pending.get(action_id)
    if action is None:
        raise HTTPException(status_code=404, detail="action not found")
    if action["status"] != "pending":
        raise HTTPException(status_code=409, detail=f"action already {action['status']}")
    action["status"] = "denied"
    action["deny_reason"] = (body or {}).get("reason", "")
    return action


@router.post("/{action_id}/rollback")
async def rollback_action(action_id: str):
    action = _pending.get(action_id)
    if action is None:
        raise HTTPException(status_code=404, detail="action not found")
    action["status"] = "rolled_back"
    return action
