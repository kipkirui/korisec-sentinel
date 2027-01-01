"""Hosted LLM gateway, usage ledger, provider views."""

import os

import pytest

from pkg.auth import jwt_auth
from pkg.llm.hosted_gateway import HOSTED_PROVIDER_ID, authorize_hosted_call, cloud_mode
from pkg.llm.provider_store import LLMProviderStore
from pkg.llm.provider_views import list_providers_for_identity
from pkg.llm.usage_ledger import bind_usage_store, list_usage_events, record_usage
from pkg.llm.usage_store import MemoryUsageStore


@pytest.fixture(autouse=True)
def _clean(monkeypatch, tmp_path):
    jwt_auth._users.clear()
    jwt_auth._bootstrap_attempted = True
    bind_usage_store(MemoryUsageStore())
    monkeypatch.setenv("KORISEC_CLOUD_MODE", "true")
    monkeypatch.setenv("OPENROUTER_API_KEY", "sk-or-test-secret")
    monkeypatch.delenv("KORISEC_PLATFORM_LLM_API_KEY", raising=False)
    yield


def test_cloud_mode_hides_env_openrouter_from_store_sync(tmp_path):
    store = LLMProviderStore(path=tmp_path / "llm_providers.json")
    ids = {p["id"] for p in store.list_public() if p.get("status") == "connected"}
    assert "openrouter" not in ids


def test_managed_user_sees_hosted_provider_not_platform_key():
    user = jwt_auth.create_user("ai@example.com", "secret12")
    jwt_auth.update_billing_record(user["id"], plan="managed")
    user = jwt_auth.get_user_by_id(user["id"])
    import pathlib

    store = LLMProviderStore(path=pathlib.Path(os.devnull) / "llm_providers.json")
    rows = list_providers_for_identity(store, user=user)
    hosted = [r for r in rows if r["id"] == HOSTED_PROVIDER_ID]
    assert len(hosted) == 1
    assert hosted[0]["key_visible"] is False
    assert "openrouter" not in {r["id"] for r in rows if r.get("source") == "env"}


def test_usage_audit_per_action():
    user = jwt_auth.create_user("q@example.com", "secret12")
    jwt_auth.update_billing_record(user["id"], plan="managed")
    tid = user["tenant_id"]
    record_usage(
        tid,
        tokens_in=100,
        tokens_out=50,
        service="code-agent",
        action_id="act-123",
        campaign_id="camp-9",
    )
    events = list_usage_events(tid, service="code-agent")
    assert events["total"] >= 1
    assert events["events"][0]["action_id"] == "act-123"
    assert events["events"][0]["tokens_total"] == 150


def test_authorize_denied_writes_audit_event():
    user = jwt_auth.create_user("d@example.com", "secret12")
    jwt_auth.update_billing_record(user["id"], plan="managed")
    tid = user["tenant_id"]
    authorize_hosted_call(tid, estimated_tokens=10, service="defense-action")
    with pytest.raises(ValueError):
        authorize_hosted_call(
            tid,
            estimated_tokens=10_000_000,
            service="defense-action",
            action_id="act-big",
        )
    denied = list_usage_events(tid, event_type="denied")
    assert denied["total"] >= 1
    assert denied["events"][0].get("deny_reason")


def test_byok_plan_cannot_authorize_hosted():
    user = jwt_auth.create_user("c@example.com", "secret12")
    jwt_auth.update_billing_record(user["id"], plan="cloud")
    with pytest.raises(PermissionError):
        authorize_hosted_call(user["tenant_id"])


def test_byok_usage_is_audited_without_hosted_cap():
    user = jwt_auth.create_user("byok@example.com", "secret12")
    jwt_auth.update_billing_record(user["id"], plan="cloud")
    tid = user["tenant_id"]
    summary = record_usage(
        tid,
        tokens_in=2_000_000,
        tokens_out=2_000_000,
        service="code-agent",
        provider="openai",
        apply_hosted_limits=False,
    )
    assert summary["mode"] == "byok"
    assert summary["blocked"] is False
    assert summary["token_limit"] is None
    events = list_usage_events(tid, service="code-agent")
    assert events["total"] >= 1
    assert events["events"][0]["provider"] == "openai"