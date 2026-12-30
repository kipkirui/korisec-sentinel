"""Event publishing interface shared by all agents and services.

Agents never call Redis/Postgres directly; they publish :class:`Event` objects
through an :class:`EventPublisher`. Concrete implementations live in
``pkg/bus`` (Redis Streams) and in tests (in-memory).
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Dict, Optional

from .identifiers import new_correlation_id, now_iso


@dataclass
class Event:
    """A single message on the KoriSec event bus.

    Attributes:
        topic: Bus topic / stream name (e.g. ``raw.events``).
        payload: JSON-serializable payload, typically a serialized core model.
        correlation_id: ID linking this event to an incident chain.
        timestamp: ISO-8601 UTC when the event was created.
        headers: Optional opaque metadata (routing hints, retry count, …).
    """

    topic: str
    payload: Dict[str, Any]
    correlation_id: Optional[str] = None
    timestamp: str = field(default_factory=now_iso)
    headers: Dict[str, str] = field(default_factory=dict)

    def with_correlation_id(self, correlation_id: str) -> "Event":
        """Return a copy carrying the given correlation ID."""
        return Event(
            topic=self.topic,
            payload=self.payload,
            correlation_id=correlation_id,
            timestamp=self.timestamp,
            headers=dict(self.headers),
        )


class EventPublisher(ABC):
    """Publish :class:`Event` objects to the shared event bus."""

    @abstractmethod
    def publish(self, event: Event) -> str:
        """Publish ``event`` and return the bus-assigned message ID."""

    @abstractmethod
    def publish_batch(self, events: list[Event]) -> list[str]:
        """Publish several events in one bus round-trip."""

    @abstractmethod
    def close(self) -> None:
        """Release any bus connections."""
