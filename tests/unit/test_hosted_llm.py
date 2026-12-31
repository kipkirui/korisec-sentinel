"""Hosted LLM gateway, usage ledger, provider views."""

import os

import pytest

from pkg.auth import jwt_auth
from pkg.llm import usage_ledger
from pkg.llm.hosted_gateway import HOSTED_PROVIDER_ID, authorize_hosted_call, cloud_mode
from pkg.llm.provider_store import LLMProviderStore
from pkg.llm.provider_views import list_providers_for_identity


@pytest.fixture(autouse=True)
def _clean(monkeypatch, tmp_path):
    jwt_auth._users.clear()
    jwt_auth._bootstrap_attempted = True
    usage_ledger._ledgers.clear()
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


def test_authorize_and_usage_quota():
    user = jwt_auth.create_user("q@example.com", "secret12")
    jwt_auth.update_billing_record(user["id"], plan="managed")
    tid = user["tenant_id"]
    authorize_hosted_call(tid, estimated_tokens=100)
    usage_ledger.record_usage(tid, tokens_in=100, tokens_out=50)
    summary = usage_ledger.usage_summary(tid)
    assert summary["tokens_total"] == 150

    jwt_auth.update_billing_record(user["id"], plan="cloud")
    with pytest.raises(PermissionError):
        authorize_hosted_call(tid)