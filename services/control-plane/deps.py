"""Dependency injection: wire external services (Postgres, Redis bus, store).

For Phase 0 the control plane runs against whatever is reachable via env vars;
when a backing service is absent it degrades to in-memory implementations so
the API surface can be exercised standalone (§11 Phase 0, §17 compose).
"""

from __future__ import annotations

import os
from typing import Optional

from pkg.core.bus import EventPublisher
from pkg.bus import MemoryBus, RedisBus, publish_validated
from pkg.memory import MemoryStore, CampaignStore, EventStore

_bus: Optional[EventPublisher] = None
_store: Optional[CampaignStore & EventStore] = None  # type: ignore[valid-type]


async def bootstrap() -> None:
    global _bus, _store

    # Event bus: Redis if reachable, else in-memory.
    redis_url = os.getenv("KORISEC_REDIS_URL", "redis://localhost:6379/0")
    try:
        _bus = RedisBus(url=redis_url)
        _bus._client.ping()  # type: ignore[attr-defined]
    except Exception:  # pragma: no cover - dev fallback
        _bus = MemoryBus()

    _store = MemoryStore()


async def teardown() -> None:
    global _bus, _store
    if _bus is not None:
        _bus.close()
    _bus = None
    _store = None


def get_bus() -> EventPublisher:
    assert _bus is not None, "bus not initialised"
    return _bus


def get_store() -> CampaignStore:
    assert _store is not None, "store not initialised"
    return _store  # type: ignore[return-value]
