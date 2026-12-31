"""Self-hosted bootstrap and secret loading."""

from __future__ import annotations

import os
from pathlib import Path

import pytest


def test_read_secret_from_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("KORISEC_API_KEY", raising=False)
    secret_file = tmp_path / "key.txt"
    secret_file.write_text("ksec_op_test\n", encoding="utf-8")
    monkeypatch.setenv("KORISEC_API_KEY_FILE", str(secret_file))

    from pkg.auth.env_secrets import read_secret

    assert read_secret("KORISEC_API_KEY") == "ksec_op_test"


def test_bootstrap_writes_files(tmp_path: Path) -> None:
    from pkg.auth.bootstrap import bootstrap_secrets_dir

    written = bootstrap_secrets_dir(tmp_path, overwrite=True)
    assert (tmp_path / "korisec_api_key").is_file()
    assert written["korisec_api_key"].startswith("ksec_op_")
    assert written["korisec_jwt_secret"]
    assert written["llm_router_master_key"]


def test_openrouter_catalog_gateway() -> None:
    from pkg.llm.provider_store import PROVIDER_CATALOG

    assert PROVIDER_CATALOG["openrouter"]["category"] == "gateway"


def test_api_key_store_reads_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    key = "ksec_op_fromfile"
    (tmp_path / "k").write_text(key + "\n", encoding="utf-8")
    monkeypatch.delenv("KORISEC_API_KEY", raising=False)
    monkeypatch.setenv("KORISEC_API_KEY_FILE", str(tmp_path / "k"))
    monkeypatch.delenv("KORISEC_API_KEYS", raising=False)

    from pkg.auth.api_key import APIKeyStore

    store = APIKeyStore()
    assert store.lookup(key) is not None
    assert store.lookup(key).has_scope("*")