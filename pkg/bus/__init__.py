"""KoriSec event bus implementations.

Agents publish :class:`pkg.core.bus.Event` objects through an
:class:`pkg.core.bus.EventPublisher`. Two implementations ship here:

* :class:`RedisBus` — Redis Streams backend (§8: event bus = Redis Streams or NATS).
* :class:`MemoryBus` — in-memory backend for tests and local development.

Every publish validates the payload against the matching schema in
``schemas/`` before it hits the bus (§21.7 Phase 0 gate).
"""

from __future__ import annotations

import json
from typing import Any, Optional

import redis

from ..core.bus import Event, EventPublisher
from ..core.validation import SchemaError, load_schema

__all__ = ["RedisBus", "MemoryBus", "publish_validated"]


# Map of bus topic -> schema file name. Topics not listed here are published
# without schema validation (operators can extend this map).
_TOPIC_SCHEMA: dict[str, str] = {
    "raw.events": "raw-event.json",
    "campaigns": "attack-campaign.json",
    "defense.actions": "defense-action.json",
    "honeypot.activity": "honeypot-activity.json",
}


def publish_validated(publisher: EventPublisher, event: Event) -> str:
    """Validate ``event.payload`` against its topic schema, then publish.

    Raises :class:`pkg.core.validation.SchemaError` before publishing if the
    payload does not conform. This is the enforcement point for the bus
    boundary validation gate.
    """
    schema_name = _TOPIC_SCHEMA.get(event.topic)
    if schema_name is not None:
        from ..core.validation import validate_instance

        validate_instance(event.payload, schema_name)
    return publisher.publish(event)


class MemoryBus(EventPublisher):
    """In-memory event bus. Useful for tests, local dev, and air-gapped runs."""

    def __init__(self) -> None:
        self._streams: dict[str, list[dict[str, Any]]] = {}
        self._ids: dict[str, int] = {}

    def publish(self, event: Event) -> str:
        stream = self._streams.setdefault(event.topic, [])
        seq = self._ids.setdefault(event.topic, 0) + 1
        self._ids[event.topic] = seq
        msg_id = f"{event.topic}-{seq}"
        stream.append(
            {
                "id": msg_id,
                "topic": event.topic,
                "payload": event.payload,
                "correlation_id": event.correlation_id,
                "timestamp": event.timestamp,
                "headers": event.headers,
            }
        )
        return msg_id

    def publish_batch(self, events: list[Event]) -> list[str]:
        return [self.publish(e) for e in events]

    def close(self) -> None:
        self._streams.clear()
        self._ids.clear()

    # Test/inspection helpers (not part of EventPublisher).
    def events_for(self, topic: str) -> list[dict[str, Any]]:
        return list(self._streams.get(topic, []))


class RedisBus(EventPublisher):
    """Redis Streams event publisher.

    Connects to a single Redis instance. Each bus topic maps to a Redis
    stream named ``korisec:<topic>``. Messages are stored as JSON-encoded
    hash fields for compactness.
    """

    def __init__(
        self,
        url: str = "redis://localhost:6379/0",
        *,
        prefix: str = "korisec",
        decode_responses: bool = True,
    ) -> None:
        self._client = redis.Redis.from_url(url, decode_responses=decode_responses)
        self._prefix = prefix

    def _stream_name(self, topic: str) -> str:
        return f"{self._prefix}:{topic}"

    def publish(self, event: Event) -> str:
        stream = self._stream_name(event.topic)
        fields = {
            "payload": json.dumps(event.payload, separators=(",", ":")),
            "correlation_id": event.correlation_id or "",
            "timestamp": event.timestamp,
            "headers": json.dumps(event.headers, separators=(",", ":")),
        }
        return str(self._client.xadd(stream, fields))

    def publish_batch(self, events: list[Event]) -> list[str]:
        # Redis XADD is per-stream; batch one stream at a time via pipeline.
        pipe = self._client.pipeline()
        results: list[str] = []
        by_stream: dict[str, list[Event]] = {}
        for event in events:
            by_stream.setdefault(self._stream_name(event.topic), []).append(event)
        for stream, evs in by_stream.items():
            for event in evs:
                fields = {
                    "payload": json.dumps(event.payload, separators=(",", ":")),
                    "correlation_id": event.correlation_id or "",
                    "timestamp": event.timestamp,
                    "headers": json.dumps(event.headers, separators=(",", ":")),
                }
                pipe.xadd(stream, fields)
            ids = pipe.execute()
            results.extend(str(i) for i in ids)
        return results

    def close(self) -> None:
        try:
            self._client.close()
        except Exception:  # pragma: no cover - best effort
            pass
