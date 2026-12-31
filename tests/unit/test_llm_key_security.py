"""LLM provider key encryption and tenant paths."""

from pathlib import Path

import pytest

from pkg.llm.key_security import require_encrypted_provider_keys
from pkg.llm.provider_store import LLMProviderStore
from pkg.llm.secrets import decrypt_api_key, encrypt_api_key


def test_encrypt_roundtrip(monkeypatch):
    monkeypatch.setenv("LLM_ROUTER_MASTER_KEY", "unit-test-master-key-not-for-prod")
    plain = "sk-secret-test"
    enc = encrypt_api_key(plain)
    assert enc != plain
    assert decrypt_api_key(enc) == plain


def test_enforce_encryption_blocks_upsert_without_master(monkeypatch, tmp_path):
    monkeypatch.setenv("KORISEC_PROFILE", "compose")
    monkeypatch.delenv("LLM_ROUTER_MASTER_KEY", raising=False)
    monkeypatch.delenv("LLM_ROUTER_MASTER_KEY_FILE", raising=False)
    store = LLMProviderStore(path=tmp_path / "llm_providers.json")
    with pytest.raises(RuntimeError, match="LLM_ROUTER_MASTER_KEY"):
        require_encrypted_provider_keys()
    with pytest.raises(RuntimeError):
        store.upsert("openai", api_key="sk-x", model="gpt-4o", capability_tags=["code"])


def test_tenant_file_isolation(tmp_path, monkeypatch):
    monkeypatch.setenv("LLM_ROUTER_MASTER_KEY", "unit-test-master-key-not-for-prod")
    a = LLMProviderStore(path=tmp_path / "tenants" / "a" / "llm_providers.json")
    b = LLMProviderStore(path=tmp_path / "tenants" / "b" / "llm_providers.json")
    a.upsert("openai", api_key="sk-aaa", model="gpt-4o", capability_tags=["code"])
    assert "openai" in a._by_id
    assert "openai" not in b._by_id
    pub = a.list_public()
    row = next(r for r in pub if r["id"] == "openai")
    assert "sk-aaa" not in str(pub)
    assert row["status"] == "connected"