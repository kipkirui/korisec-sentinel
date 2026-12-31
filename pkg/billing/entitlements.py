"""Plan entitlements for Cloud tenants."""

from __future__ import annotations

from pkg.auth.jwt_auth import _user_record_by_id, get_user_by_id
from pkg.billing.catalog import plan_includes_hosted_models


def hosted_models_enabled(*, user_id: str | None = None, tenant_id: str | None = None) -> bool:
    """True when this account may use operator-hosted model routing (Cloud + AI)."""
    uid = user_id or tenant_id
    if not uid:
        return False
    user = _user_record_by_id(uid)
    if user is None:
        pub = get_user_by_id(uid)
        if pub is None:
            return False
        return plan_includes_hosted_models(pub.get("plan") or "trial")
    plan = user.get("plan") or "trial"
    return plan_includes_hosted_models(plan)


def entitlement_summary(*, user_id: str) -> dict:
    user = get_user_by_id(user_id)
    if user is None:
        return {"hosted_models": False, "plan": None}
    return {
        "plan": user.get("plan"),
        "hosted_models": bool(user.get("hosted_models")),
        "subscription_active": bool(user.get("subscription_active")),
    }