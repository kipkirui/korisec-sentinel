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
from pydantic import BaseModel

from deps import get_store, get_bus, get_auth, get_audit
from api.auth_deps import automation_context, require_automation, require_dashboard_user
from pkg.detect.cloudflare import block_ip
from pkg.sites.store import get_site_store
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


def remember_action(record: dict[str, Any]) -> None:
    action_id = record.get("action_id")
    if action_id:
        _pending[action_id] = record


def _tenant(user: dict) -> str:
    return str(user.get("tenant_id") or user["id"])


def _load_action(action_id: str) -> Optional[dict[str, Any]]:
    action = _pending.get(action_id)
    if action is not None:
        return action
    try:
        stored = get_site_store().get_action(action_id)
    except Exception:
        stored = None
    if stored:
        _pending[action_id] = stored
    return stored


def _owned_action(action_id: str, user: Optional[dict]) -> dict[str, Any]:
    action = _load_action(action_id)
    if action is None:
        raise HTTPException(status_code=404, detail="action not found")
    if user is not None:
        tenant_id = _tenant(user)
        if action.get("tenant_id") and action.get("tenant_id") != tenant_id:
            raise HTTPException(status_code=404, detail="action not found")
    return action


def _apply_edge_action(action: dict[str, Any], *, rollback: bool = False) -> None:
    params = action.get("parameters") or {}
    site_id = params.get("site_id")
    if not site_id:
        return
    store = get_site_store()
    site = store.get_site(site_id)
    if site is None:
        return
    action_type = action.get("action_type")
    if action_type == "ip_block":
        ip = params.get("ip")
        if not ip:
            return
        if rollback:
            store.remove_block(site_id, ip)
        else:
            store.add_block(site_id, ip, reason="approved block")
            if site.get("cloudflare_connected") and site.get("cloudflare_token") and site.get("cloudflare_zone_id"):
                try:
                    block_ip(site["cloudflare_token"], site["cloudflare_zone_id"], ip)
                except Exception:
                    pass
    elif action_type == "rate_limit_update":
        if rollback:
            store.update_site(site_id, rate_limit_per_min=60, auth_rate_limit_per_min=12)
        else:
            store.update_site(site_id, rate_limit_per_min=30, auth_rate_limit_per_min=8)
    elif action_type == "waf_rule" and params.get("rule") in ("challenge", "escalate_under_attack"):
        if rollback:
            store.update_site(site_id, challenge_scope="probes")
        else:
            store.update_site(site_id, challenge_scope="html" if site.get("mode") != "under_attack" else "all")


@router.get("", response_model=dict[str, Any])
async def list_actions(status: Optional[str] = None, store=Depends(get_store), user=Depends(require_dashboard_user)):
    tenant_id = _tenant(user)
    items = [a for a in _pending.values() if not a.get("tenant_id") or a.get("tenant_id") == tenant_id]
    try:
        stored = get_site_store().list_actions(tenant_id)
        seen = {i.get("action_id") for i in items}
        for row in stored:
            if row.get("action_id") not in seen:
                items.append(row)
    except Exception:
        pass
    if status:
        items = [a for a in items if a.get("status") == status]
    return {"actions": items, "count": len(items)}


class DecisionToken(BaseModel):
    token: str


@router.get("/decide/preview")
async def preview_decision(token: str):
    from pkg.alerts.tokens import read_decision_token

    try:
        body = read_decision_token(token)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    action = _load_action(body["a"])
    if action is None:
        raise HTTPException(status_code=404, detail="action not found")
    return {
        "action_id": action.get("action_id"),
        "action_type": action.get("action_type"),
        "campaign_id": action.get("campaign_id"),
        "status": action.get("status"),
        "parameters": action.get("parameters"),
        "decision": body["d"],
    }


@router.post("/decide")
async def decide_with_token(body: DecisionToken, audit=Depends(get_audit)):
    from pkg.alerts.tokens import consume_decision_token

    try:
        parsed = consume_decision_token(body.token)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    action = _load_action(parsed["a"])
    if action is None:
        raise HTTPException(status_code=404, detail="action not found")
    if action.get("status") != "pending":
        raise HTTPException(status_code=409, detail=f"action already {action.get('status')}")
    if parsed["d"] == "approve":
        action["status"] = "approved"
        action["approved_by"] = "signed-link"
        _apply_edge_action(action)
        status = "approved"
    else:
        action["status"] = "denied"
        action["deny_reason"] = "denied from signed link"
        status = "denied"
    try:
        get_site_store().set_action_status(action["action_id"], status)
    except Exception:
        pass
    from pkg.core.identifiers import new_uuid
    from pkg.audit.writer import AuditEntry

    audit.write(
        AuditEntry(
            id=new_uuid(),
            timestamp=now_iso(),
            actor="signed-link",
            action=f"action.{status}",
            target=action.get("action_id"),
            result=status,
            correlation_id=action.get("campaign_id", ""),
            details={"via": "signed-link"},
        )
    )
    return action


@router.get("/{action_id}")
async def get_action(action_id: str, user=Depends(require_dashboard_user)):
    return _owned_action(action_id, user)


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
    ctx=Depends(automation_context),
):
    """Approve a pending defense action (§20.5). Requires automation scope."""
    action = _owned_action(action_id, ctx.get("user"))
    if action["status"] != "pending":
        raise HTTPException(status_code=409, detail=f"action already {action['status']}")
    action["status"] = "approved"
    action["approved_by"] = (body or {}).get("comment", "operator")
    _apply_edge_action(action)
    try:
        get_site_store().set_action_status(action_id, "approved", approved_by=action["approved_by"])
    except Exception:
        pass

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
    ctx=Depends(automation_context),
):
    """Deny a pending defense action (§20.5). Requires automation scope."""
    action = _owned_action(action_id, ctx.get("user"))
    if action["status"] != "pending":
        raise HTTPException(status_code=409, detail=f"action already {action['status']}")
    action["status"] = "denied"
    action["deny_reason"] = (body or {}).get("reason", "")
    try:
        get_site_store().set_action_status(action_id, "denied", deny_reason=action["deny_reason"])
    except Exception:
        pass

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
    ctx=Depends(automation_context),
):
    """Rollback a defense action (§20.5). Requires automation scope."""
    action = _owned_action(action_id, ctx.get("user"))
    action["status"] = "rolled_back"
    _apply_edge_action(action, rollback=True)
    try:
        get_site_store().set_action_status(action_id, "rolled_back")
    except Exception:
        pass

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
