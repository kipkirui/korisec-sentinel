"""Policy & Fight Mode routes (§20.6).

Phase 1 security gate (§21.7):
  * Mutating endpoints require a Bearer API key with ``*`` (admin) scope (§20 auth)
  * Policy/Fight Mode changes are audited (§16, §21.3)
"""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, status

from deps import get_audit
from api.auth_deps import require_admin
from pkg.core.identifiers import new_uuid, now_iso
from pkg.policy import PolicyEngine, PolicyRule, FightModeProfile, AutonomyLevel

router = APIRouter()

# Module-level engine mirrors actions.py; in Phase 1 this loads from policy files.
_DEFAULT_RULES = [
    PolicyRule(action_type="ip_block", environment="prod", autonomy=AutonomyLevel.REQUEST_APPROVAL, max_scope="/24"),
    PolicyRule(action_type="cidr_block", environment="prod", autonomy=AutonomyLevel.DENY),
    PolicyRule(action_type="rate_limit_update", environment="*", autonomy=AutonomyLevel.AUTO),
]
_policy = PolicyEngine(rules=_DEFAULT_RULES)


def _audit_policy_change(
    audit,
    action: str,
    actor: str,
    result: str,
    details: Optional[dict[str, Any]] = None,
) -> None:
    """Write a policy/Fight Mode change to the audit store."""
    from pkg.audit.writer import AuditEntry

    audit.write(
        AuditEntry(
            id=new_uuid(),
            timestamp=now_iso(),
            correlation_id=new_uuid(),
            actor=actor,
            action=action,
            target="policy",
            result=result,
            details=details or {},
        )
    )


@router.get("/policy")
async def get_policy():
    """Effective policy summary (merged profiles)."""
    return {
        "default_autonomy": _policy._default_autonomy,
        "rules": [
            {
                "action_type": r.action_type,
                "environment": r.environment,
                "autonomy": r.autonomy,
                "max_scope": r.max_scope,
                "requires_approval": r.requires_approval,
                "allowed_roles": r.allowed_roles,
            }
            for r in _policy._rules
        ],
        "fight_mode": {
            "enabled": _policy.fight_mode.enabled,
            "pre_approved": _policy.fight_mode.pre_approved,
            "expiry": _policy.fight_mode.expiry,
        },
    }


@router.put("/policy/active")
async def set_policy_active(
    body: dict[str, Any],
    audit=Depends(get_audit),
    _key=Depends(require_admin),
):
    """Switch policy file set (admin; audited). Requires ``*`` scope.

    Phase 0: accept an inline policy document; Phase 1 loads from policy/ files.
    """
    global _policy
    try:
        rules = [PolicyRule(**r) for r in body.get("rules", [])]
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"invalid policy: {exc}") from exc
    _policy = PolicyEngine(
        rules=rules,
        default_autonomy=body.get("default_autonomy", "request_approval"),
    )

    _audit_policy_change(
        audit,
        action="policy.switch",
        actor=body.get("source_agent", "admin"),
        result="switched",
        details={"rule_count": len(rules), "default_autonomy": _policy._default_autonomy},
    )
    return {"status": "switched", "rule_count": len(rules)}


@router.get("/fight-mode")
async def get_fight_mode():
    """Current state: off | on | auto, expiry."""
    fm = _policy.fight_mode
    return {
        "state": "on" if fm.enabled else "off",
        "enabled": fm.enabled,
        "duration_minutes": fm.duration_minutes,
        "reason": fm.reason,
        "expiry": fm.expiry,
        "pre_approved": fm.pre_approved,
    }


@router.post("/fight-mode")
async def set_fight_mode(
    body: dict[str, Any],
    audit=Depends(get_audit),
    _key=Depends(require_admin),
):
    """Body: { enable, duration_minutes, reason }. Requires ``*`` scope."""
    enable = bool(body.get("enable", False))
    if enable:
        _policy.activate_fight_mode(
            duration_minutes=int(body.get("duration_minutes", 120)),
            reason=body.get("reason", "operator-activated"),
            pre_approved=list(body.get("pre_approved", [])),
        )
        result = "activated"
    else:
        _policy.deactivate_fight_mode()
        result = "deactivated"

    _audit_policy_change(
        audit,
        action="fight_mode.change",
        actor=body.get("source_agent", "admin"),
        result=result,
        details={
            "enabled": enable,
            "duration_minutes": body.get("duration_minutes"),
            "reason": body.get("reason"),
            "pre_approved": body.get("pre_approved", []),
        },
    )
    return await get_fight_mode()


@router.delete("/fight-mode")
async def clear_fight_mode(
    audit=Depends(get_audit),
    _key=Depends(require_admin),
):
    """Return to normal policy (admin; audited). Requires ``*`` scope."""
    _policy.deactivate_fight_mode()

    _audit_policy_change(
        audit,
        action="fight_mode.change",
        actor="admin",
        result="deactivated",
        details={"reason": "manual_clear"},
    )
    return await get_fight_mode()


@router.get("/llm/routes")
async def llm_routes(limit: int = 10):
    """Last N LLM routing decisions (redacted prompts optional)."""
    from pkg.llm import LLMRouter

    router = LLMRouter()
    decisions = router.last_decisions(n=limit)
    return {
        "routes": [
            {
                "provider": d.provider,
                "category": d.category,
                "model": d.model,
                "capability_tags": d.capability_tags,
                "reason": d.reason,
                "attempt": d.attempt,
                "timestamp": d.timestamp,
            }
            for d in decisions
        ]
    }
