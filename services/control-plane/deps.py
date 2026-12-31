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
_llm_store: Optional[LLMProviderStore] = None
_llm_router: Optional[LLMRouter] = None


async def bootstrap() -> None:
    global _bus, _store, _auth, _audit, _llm_store, _llm_router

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
    _llm_store = LLMProviderStore(path=data_dir / "llm_providers.json")
    bind_usage_store(usage_store_from_env())
    providers = _llm_store.build_router_providers()
    _llm_router = LLMRouter(providers=providers if providers else None)


async def teardown() -> None:
    global _bus, _store, _auth, _audit, _llm_store, _llm_router
    if _bus is not None:
        _bus.close()
    _bus = None
    _store = None
    _auth = None
    _audit = None
    _llm_store = None
    _llm_router = None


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


def get_llm_store() -> LLMProviderStore:
    assert _llm_store is not None, "llm store not initialised"
    return _llm_store


def get_llm_router() -> LLMRouter:
    assert _llm_router is not None, "llm router not initialised"
    return _llm_router


def refresh_llm_router() -> None:
    global _llm_router
    assert _llm_store is not None
    providers = _llm_store.build_router_providers()
    _llm_router = LLMRouter(providers=providers if providers else None)
