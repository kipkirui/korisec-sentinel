"""Base agent worker for the KoriSec defense swarm (§10).

Every agent role subclasses :class:`AgentBase`. The worker:

1. Subscribes to its input topic(s) on the event bus (pkg.bus).
2. Handles each event in :meth:`handle_event`, producing zero or more
   output events published back to the bus.
3. Respects the policy engine — agents never bypass it (§19.2).
4. Runs as a standalone process; ``AGENT_ROLE`` selects the role.

For Phase 0 the in-memory ``MemoryBus`` is used with a polling loop; a
Redis-backed consumer would use ``XREADGROUP`` against the same stream names.
"""

from __future__ import annotations

import os
import signal
import time
from abc import ABC, abstractmethod
from typing import Any, Callable, Optional

from pkg.core.bus import Event, EventPublisher
from pkg.bus import MemoryBus, publish_validated
from pkg.core.validation import SchemaError
from pkg.memory import MemoryStore


class AgentBase(ABC):
    """Abstract base for all KoriSec agents."""

    #: Bus topics this agent consumes.
    input_topics: list[str] = []
    #: Bus topic this agent publishes results to.
    output_topic: Optional[str] = None

    def __init__(
        self,
        role: str,
        bus: Optional[EventPublisher] = None,
        store: Optional[MemoryStore] = None,
        poll_interval: float = 1.0,
    ) -> None:
        self.role = role
        self.bus = bus or MemoryBus()
        self.store = store or MemoryStore()
        self.poll_interval = poll_interval
        self._running = False
        # Per-topic cursor for the in-memory bus (offset of last processed msg).
        self._cursors: dict[str, int] = {}

    # ------------------------------------------------------------------ #
    # Lifecycle
    # ------------------------------------------------------------------ #
    def start(self) -> None:
        self._running = True
        signal.signal(signal.SIGTERM, self._stop)
        signal.signal(signal.SIGINT, self._stop)
        self._loop()

    def _stop(self, signum, frame) -> None:  # noqa: signature required by signal
        self._running = False

    def _loop(self) -> None:
        print(f"[{self.role}] agent started (topics: {self.input_topics})")
        while self._running:
            try:
                self._tick()
            except Exception as exc:  # pragma: no cover - never kill the loop
                print(f"[{self.role}] tick error: {exc}")
            time.sleep(self.poll_interval)

    def _tick(self) -> None:
        for topic in self.input_topics:
            events = self._read_topic(topic)
            for event in events:
                self.handle_event(event)

    def _read_topic(self, topic: str) -> list[dict[str, Any]]:
        """Read new events from a topic since the last cursor."""
        if isinstance(self.bus, MemoryBus):
            stream = self.bus.events_for(topic)
            cursor = self._cursors.get(topic, 0)
            new = stream[cursor:]
            self._cursors[topic] = len(stream)
            return new
        # RedisBus has no read-side in Phase 0; polling is MemoryBus-only.
        return []

    # ------------------------------------------------------------------ #
    # Publishing
    # ------------------------------------------------------------------ #
    def publish(self, payload: dict[str, Any], topic: Optional[str] = None,
                correlation_id: Optional[str] = None) -> str:
        """Publish a validated event to the bus."""
        target = topic or self.output_topic
        if target is None:
            raise RuntimeError(f"{self.role}: no output topic configured")
        event = Event(topic=target, payload=payload,
                      correlation_id=correlation_id)
        try:
            return publish_validated(self.bus, event)
        except SchemaError as exc:
            print(f"[{self.role}] schema validation failed: {exc}")
            raise

    # ------------------------------------------------------------------ #
    # Subclass API
    # ------------------------------------------------------------------ #
    @abstractmethod
    def handle_event(self, event: dict[str, Any]) -> None:
        """Handle a single bus event. Subclasses publish output events here."""


__all__ = ["AgentBase"]
