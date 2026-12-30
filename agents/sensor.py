"""Sensor agent (§10.1).

Ingests raw signals from ingested logs and emits normalized ``RawEvent``
objects onto the ``raw.events`` bus topic.

Input:  none (sensors are sources; they read from the ingest API or logs)
Output: ``raw.events``  →  consumed by analysts
"""

from __future__ import annotations

from typing import Any, Optional

from pkg.core.identifiers import new_correlation_id, new_uuid, now_iso
from pkg.core.models import RawEvent, RawEventType
from pkg.core.validation import validate_instance
from pkg.bus import publish_validated
from agents.base import AgentBase


class SensorAgent(AgentBase):
    input_topics: list[str] = []
    output_topic = "raw.events"

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        # In Phase 0 the sensor reads a small in-memory sample; Phase 1 reads
        # from the ingest API / syslog shippers / cloud log exports.
        self._sample_events: list[dict[str, Any]] = [
            {
                "event_type": "AuthAttempt",
                "normalized": {
                    "endpoint": "/auth/verify-otp",
                    "method": "POST",
                    "ip": "203.0.113.45",
                    "is_tor": True,
                    "is_residential_proxy": False,
                    "is_vpn": False,
                    "user_agent": "Mozilla/5.0 (bot)",
                    "tls_fingerprint": "abc123",
                    "fingerprint_hash": "hash-456",
                    "success": False,
                    "status_code": 401,
                    "timestamp_observed": now_iso(),
                },
            },
            {
                "event_type": "TrafficAnomaly",
                "normalized": {
                    "endpoint": "/login",
                    "method": "POST",
                    "ip": "198.51.100.90",
                    "is_tor": False,
                    "is_vpn": True,
                    "user_agent": "python-requests/2.31",
                    "success": False,
                    "status_code": 429,
                    "timestamp_observed": now_iso(),
                },
            },
        ]
        self._index = 0

    def handle_event(self, event: dict[str, Any]) -> None:
        # Sensors are sources: on each tick they emit sample raw events.
        if self._index >= len(self._sample_events):
            return
        raw = self._sample_events[self._index]
        self._index += 1

        event_model = RawEvent(
            source_agent=self.role,
            event_type=raw["event_type"],
            normalized=raw["normalized"],
        )
        # Validate against the canonical schema before publishing.
        validate_instance(event_model.model_dump(mode="json", exclude_none=True), "raw-event.json")
        self.publish(event_model.model_dump(mode="json", exclude_none=True))
        print(f"[{self.role}] emitted {raw['event_type']} "
              f"->{raw['normalized']['endpoint']} from {raw['normalized']['ip']}")


__all__ = ["SensorAgent"]
