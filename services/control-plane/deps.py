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

from pkg.auth.api_key import APIKeyStore
from pkg.audit.writer import AuditWriter, MemoryAuditWriter
from pkg.audit.postgres import PostgresAuditWriter
from pkg.core.bus import EventPublisher
from pkg.bus import MemoryBus, RedisBus, publish_validated
from pkg.memory import MemoryStore, PostgresStore, CampaignStore

_bus: Optional[EventPublisher] = None
_store: Optional[CampaignStore] = None
_auth: Optional[APIKeyStore] = None
_audit: Optional[AuditWriter] = None


async def bootstrap() -> None:
    global _bus, _store, _auth, _audit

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

    # Auth: bearer API keys from env (§13.6, §20 auth).
    _auth = APIKeyStore.from_env()


async def teardown() -> None:
    global _bus, _store, _auth, _audit
    if _bus is not None:
        _bus.close()
    _bus = None
    _store = None
    _auth = None
    _audit = None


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
