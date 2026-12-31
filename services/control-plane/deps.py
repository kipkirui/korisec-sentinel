"""Dependency injection: wire external services (Postgres, Redis bus, store).

For Phase 0 the control plane runs against whatever is reachable via env vars;
when a backing service is absent it degrades to in-memory implementations so
the API surface can be exercised standalone (§11 Phase 0, §17 compose).

Phase 1 additions:
  * API key store (pkg.auth) — bearer-token auth on mutating endpoints
  * Audit writer (pkg.audit) — append-only log of every decision/action
"""

from __future__ import annotations

import os
from typing import Optional

from pathlib import Path

from pkg.auth.api_key import APIKeyStore
from pkg.auth.install import validate_install_secrets
from pkg.auth.jwt_auth import _maybe_bootstrap_admin, reload_jwt_secret
from pkg.llm import LLMRouter
from pkg.llm.provider_store import LLMProviderStore
from pkg.llm.usage_ledger import bind_usage_store
from pkg.llm.usage_store import usage_store_from_env
from pkg.audit.writer import AuditWriter, MemoryAuditWriter
from pkg.audit.postgres import PostgresAuditWriter
from pkg.core.bus import EventPublisher
from pkg.bus import MemoryBus, RedisBus, publish_validated
from pkg.memory import MemoryStore, PostgresStore, CampaignStore

_bus: Optional[EventPublisher] = None
_store: Optional[CampaignStore] = None
_auth: Optional[APIKeyStore] = None
_audit: Optional[AuditWriter] = None
_llm_stores: dict[str, LLMProviderStore] = {}
_llm_router: Optional[LLMRouter] = None


async def bootstrap() -> None:
    global _bus, _store, _auth, _audit, _llm_stores, _llm_router

    # Event bus: Redis if reachable, else in-memory.
    redis_url = os.getenv("KORISEC_REDIS_URL", "redis://localhost:6379/0")
    try:
        _bus = RedisBus(url=redis_url)
        _bus._client.ping()  # type: ignore[attr-defined]
    except Exception:  # pragma: no cover - dev fallback
        _bus = MemoryBus()

    # Store: Postgres if DSN set and reachable, else in-memory.
    dsn = os.getenv("KORISEC_DB_DSN")
    if dsn:
        _store = PostgresStore(dsn=dsn)
        _audit = PostgresAuditWriter(dsn=dsn)
    else:
        _store = MemoryStore()
        _audit = MemoryAuditWriter()

    reload_jwt_secret()
    validate_install_secrets()

    # Auth: bearer API keys from env (§13.6, §20 auth).
    _auth = APIKeyStore.from_env()
    _maybe_bootstrap_admin()

    data_dir = Path(os.getenv("KORISEC_DATA_DIR", os.getcwd()))
    _migrate_legacy_llm_providers(data_dir)
    bind_usage_store(usage_store_from_env())
    default_store = get_llm_store("default")
    providers = default_store.build_router_providers()
    _llm_router = LLMRouter(providers=providers if providers else None)


async def teardown() -> None:
    global _bus, _store, _auth, _audit, _llm_stores, _llm_router
    if _bus is not None:
        _bus.close()
    _bus = None
    _store = None
    _auth = None
    _audit = None
    _llm_stores.clear()
    _llm_router = None


def _migrate_legacy_llm_providers(data_dir: Path) -> None:
    """Move single-file llm_providers.json into tenants/default/ once."""
    legacy = data_dir / "llm_providers.json"
    target_dir = data_dir / "tenants" / "default"
    target = target_dir / "llm_providers.json"
    if legacy.is_file() and not target.is_file():
        target_dir.mkdir(parents=True, exist_ok=True)
        target.write_bytes(legacy.read_bytes())


def get_bus() -> EventPublisher:
    assert _bus is not None, "bus not initialised"
    return _bus


def get_store() -> CampaignStore:
    assert _store is not None, "store not initialised"
    return _store  # type: ignore[return-value]


def get_auth() -> APIKeyStore:
    assert _auth is not None, "auth store not initialised"
    return _auth


def get_audit() -> AuditWriter:
    assert _audit is not None, "audit writer not initialised"
    return _audit


def get_llm_store(tenant_id: str | None = None) -> LLMProviderStore:
    """Per-tenant encrypted provider key store (isolated files under data/tenants/)."""
    tid = (tenant_id or os.getenv("KORISEC_DEFAULT_TENANT_ID") or "default").strip()
    if tid not in _llm_stores:
        data_dir = Path(os.getenv("KORISEC_DATA_DIR", os.getcwd()))
        path = data_dir / "tenants" / tid / "llm_providers.json"
        _llm_stores[tid] = LLMProviderStore(path=path)
    return _llm_stores[tid]


def get_llm_router() -> LLMRouter:
    assert _llm_router is not None, "llm router not initialised"
    return _llm_router


def refresh_llm_router(tenant_id: str | None = None) -> None:
    global _llm_router
    store = get_llm_store(tenant_id)
    providers = store.build_router_providers()
    _llm_router = LLMRouter(providers=providers if providers else None)
