"""Defense action routes (§20.5).

Actions flow through the policy engine before execution: auto actions proceed,
request_approval actions enter a pending queue for human approve/deny.

Phase 1 security gate (§21.7):
  * Mutating endpoints require a Bearer API key (§20 auth)
  * Every action decision is written to the append-only audit store (§16)
"""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, status

from deps import get_store, get_bus, get_auth, get_audit
from api.auth_deps import require_automation
from pkg.core.bus import Event
from pkg.core.identifiers import new_uuid, now_iso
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


def _audit_action(
    audit,
    action: DefenseAction,
    decision,
    actor: str,
    result: str,
    details: Optional[dict[str, Any]] = None,
) -> None:
    """Write an action decision to the append-only audit store."""
    from pkg.core.identifiers import new_uuid
    from pkg.audit.writer import AuditEntry

    audit.write(
        AuditEntry(
            id=new_uuid(),
            timestamp=now_iso(),
            actor=actor,
            action=action.action_type,
            target=action.action_id,
            result=result,
            correlation_id=action.correlation_id,
            details={
                "campaign_id": action.campaign_id,
                "parameters": action.parameters,
                "autonomy": decision.autonomy,
                "requires_approval": decision.requires_approval,
                "fight_mode": decision.fight_mode,
                "reason": decision.reason,
                **(details or {}),
            },
        )
    )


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
async def create_action(
    body: dict[str, Any],
    store=Depends(get_store),
    bus=Depends(get_bus),
    audit=Depends(get_audit),
    _key=Depends(require_automation),
):
    """Orchestrator submits a DefenseAction; policy decides auto vs approval.

    Requires Bearer API key with ``automation`` scope (§20 auth).
    Every decision is audited (§16, §21.7 Phase 1 gate).
    """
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
        result = "denied"
    else:
        action.status = (
            DefenseActionStatus.approved
            if decision.autonomy == AutonomyLevel.AUTO
            else DefenseActionStatus.pending
        )
        result = "approved" if decision.autonomy == AutonomyLevel.AUTO else "pending"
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

    # Audit the decision (Phase 1 security gate).
    _audit_action(
        audit,
        action,
        decision,
        actor=body.get("source_agent", "unknown"),
        result=result,
    )

    # Publish to the bus so agents can pick up auto-approved actions.
    bus_event = Event(
        topic="defense.actions",
        payload=action.model_dump(mode="json", exclude_none=True),
    )
    from pkg.bus import publish_validated

    try:
        publish_validated(bus, bus_event)
    except Exception:
        pass  # bus best-effort for Phase 0

    return entry


@router.post("/{action_id}/approve")
async def approve_action(
    action_id: str,
    body: Optional[dict[str, Any]] = None,
    audit=Depends(get_audit),
    _key=Depends(require_automation),
):
    """Approve a pending defense action (§20.5). Requires automation scope."""
    action = _pending.get(action_id)
    if action is None:
        raise HTTPException(status_code=404, detail="action not found")
    if action["status"] != "pending":
        raise HTTPException(status_code=409, detail=f"action already {action['status']}")
    action["status"] = "approved"
    action["approved_by"] = (body or {}).get("comment", "operator")

    from pkg.core.identifiers import new_uuid
    from pkg.audit.writer import AuditEntry

    audit.write(
        AuditEntry(
            id=new_uuid(),
            timestamp=now_iso(),
            actor=action.get("approved_by", "operator"),
            action="action.approve",
            target=action_id,
            result="approved",
            correlation_id=action.get("campaign_id", ""),
            details={"comment": action["approved_by"]},
        )
    )
    return action


@router.post("/{action_id}/deny")
async def deny_action(
    action_id: str,
    body: dict[str, Any],
    audit=Depends(get_audit),
    _key=Depends(require_automation),
):
    """Deny a pending defense action (§20.5). Requires automation scope."""
    action = _pending.get(action_id)
    if action is None:
        raise HTTPException(status_code=404, detail="action not found")
    if action["status"] != "pending":
        raise HTTPException(status_code=409, detail=f"action already {action['status']}")
    action["status"] = "denied"
    action["deny_reason"] = (body or {}).get("reason", "")

    from pkg.core.identifiers import new_uuid
    from pkg.audit.writer import AuditEntry

    audit.write(
        AuditEntry(
            id=new_uuid(),
            timestamp=now_iso(),
            actor=body.get("approved_by", "operator"),
            action="action.deny",
            target=action_id,
            result="denied",
            correlation_id=action.get("campaign_id", ""),
            details={"reason": action["deny_reason"]},
        )
    )
    return action


@router.post("/{action_id}/rollback")
async def rollback_action(
    action_id: str,
    audit=Depends(get_audit),
    _key=Depends(require_automation),
):
    """Rollback a defense action (§20.5). Requires automation scope."""
    action = _pending.get(action_id)
    if action is None:
        raise HTTPException(status_code=404, detail="action not found")
    action["status"] = "rolled_back"

    from pkg.core.identifiers import new_uuid
    from pkg.audit.writer import AuditEntry

    audit.write(
        AuditEntry(
            id=new_uuid(),
            timestamp=now_iso(),
            actor="operator",
            action="action.rollback",
            target=action_id,
            result="rolled_back",
            correlation_id=action.get("campaign_id", ""),
            details={},
        )
    )
    return action
