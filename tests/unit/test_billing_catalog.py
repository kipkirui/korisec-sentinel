"""Billing catalog and JWT plan fields."""

from pkg.auth import jwt_auth
from pkg.billing.catalog import PLAN_CATALOG, plan_includes_hosted_models


def test_managed_plan_includes_hosted_models():
    assert plan_includes_hosted_models("managed") is True
    assert plan_includes_hosted_models("cloud") is False


def test_signup_starts_on_trial_with_billing_fields():
    jwt_auth._users.clear()
    jwt_auth._bootstrap_attempted = True
    user = jwt_auth.create_user("bill@example.com", "secret12")
    assert user["plan"] == "trial"
    assert user["trial_ends_at"] is not None
    assert user["hosted_models"] is False

    jwt_auth.update_billing_record(user["id"], plan="managed", billing_subscription_code="SUB_x")
    pub = jwt_auth.get_user_by_id(user["id"])
    assert pub["plan"] == "managed"
    assert pub["hosted_models"] is True
    assert pub["subscription_active"] is True


def test_plan_catalog_pricing():
    ids = {p["id"] for p in PLAN_CATALOG}
    assert ids == {"cloud", "managed"}
    managed = next(p for p in PLAN_CATALOG if p["id"] == "managed")
    assert managed["price_usd"] == 99