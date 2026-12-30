"""Policy & Fight Mode routes (§20.6)."""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, status

from deps import get_store  # noqa: F401  (kept for symmetry)
from pkg.policy import PolicyEngine, PolicyRule, FightModeProfile, AutonomyLevel

router = APIRouter()

# Module-level engine mirrors actions.py; in Phase 1 this loads from policy files.
_DEFAULT_RULES = [
    PolicyRule(action_type="ip_block", environment="prod", autonomy=AutonomyLevel.REQUEST_APPROVAL, max_scope="/24"),
    PolicyRule(action_type="cidr_block", environment="prod", autonomy=AutonomyLevel.DENY),
    PolicyRule(action_type="rate_limit_update", environment="*", autonomy=AutonomyLevel.AUTO),
]
_policy = PolicyEngine(rules=_DEFAULT_RULES)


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
async def set_policy_active(body: dict[str, Any]):
    """Switch policy file set (admin; audited)."""
    # Phase 0: accept an inline policy document; Phase 1 loads from policy/ files.
    global _policy
    try:
        rules = [PolicyRule(**r) for r in body.get("rules", [])]
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"invalid policy: {exc}") from exc
    _policy = PolicyEngine(rules=rules, default_autonomy=body.get("default_autonomy", "request_approval"))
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
async def set_fight_mode(body: dict[str, Any]):
    """Body: { enable, duration_minutes, reason }."""
    enable = bool(body.get("enable", False))
    if enable:
        _policy.activate_fight_mode(
            duration_minutes=int(body.get("duration_minutes", 120)),
            reason=body.get("reason", "operator-activated"),
            pre_approved=list(body.get("pre_approved", [])),
        )
    else:
        _policy.deactivate_fight_mode()
    return await get_fight_mode()


@router.delete("/fight-mode")
async def clear_fight_mode():
    """Return to normal policy (admin; audited)."""
    _policy.deactivate_fight_mode()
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
