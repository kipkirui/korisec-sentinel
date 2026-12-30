"""Sensor agent (§10.1).

Ingests raw signals and emits normalized ``RawEvent`` objects onto the
``raw.events`` bus topic.

Modes:
  * ``sample`` — emit a configurable list of sample events (dev / testing)
  * ``forward`` — forward events received on the ingest topic to the bus
  * ``ingest`` — poll the control plane ingest API and republish to the bus

Input:  none (sample) or ``raw.events`` (forward) or ingest API (ingest)
Output: ``raw.events``  →  consumed by analysts
"""

from __future__ import annotations

import json
import os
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
        self.mode = os.getenv("KORISEC_SENSOR_MODE", "sample")

        # Configurable sample events (JSON list via env, or built-in defaults).
        self._sample_events: list[dict[str, Any]] = self._load_sample_events()
        self._index = 0

    def _load_sample_events(self) -> list[dict[str, Any]]:
        """Load sample events from KORISEC_SENSOR_SAMPLES env (JSON) or defaults."""
        raw = os.getenv("KORISEC_SENSOR_SAMPLES", "")
        if raw:
            try:
                return json.loads(raw)
            except json.JSONDecodeError:
                pass
        return [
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
                "event_type": "AuthAttempt",
                "normalized": {
                    "endpoint": "/auth/verify-otp",
                    "method": "POST",
                    "ip": "198.51.100.90",
                    "is_tor": True,
                    "is_residential_proxy": False,
                    "is_vpn": False,
                    "user_agent": "Mozilla/5.0 (bot)",
                    "tls_fingerprint": "abc123",
                    "fingerprint_hash": "hash-457",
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
            {
                "event_type": "EndpointProbe",
                "normalized": {
                    "endpoint": "/admin/config",
                    "method": "GET",
                    "ip": "203.0.113.45",
                    "is_tor": True,
                    "user_agent": "curl/7.88.1",
                    "success": False,
                    "status_code": 404,
                    "timestamp_observed": now_iso(),
                },
            },
        ]

    # ------------------------------------------------------------------ #
    # Event emission
    # ------------------------------------------------------------------ #
    def _emit(self, raw: dict[str, Any]) -> None:
        """Validate and publish a single RawEvent to the bus."""
        event_model = RawEvent(
            source_agent=self.role,
            event_type=raw["event_type"],
            normalized=raw["normalized"],
        )
        payload = event_model.model_dump(mode="json", exclude_none=True)
        # Validate against the canonical schema before publishing (§21.7 Phase 0).
        validate_instance(payload, "raw-event.json")
        self.publish(payload)
        print(
            f"[{self.role}] emitted {raw['event_type']} "
            f"->{raw['normalized']['endpoint']} from {raw['normalized'].get('ip','?')}"
        )

    # ------------------------------------------------------------------ #
    # AgentBase API
    # ------------------------------------------------------------------ #
    def handle_event(self, event: dict[str, Any]) -> None:
        """Handle an incoming bus event (forward mode) or emit sample events."""
        if self.mode == "sample":
            # Sensors are sources: emit sample events on each tick.
            if self._index >= len(self._sample_events):
                self._index = 0  # loop continuously for demo purposes
            raw = self._sample_events[self._index]
            self._index += 1
            self._emit(raw)
        elif self.mode == "forward":
            # Re-forward an event already on the bus (e.g. from ingest).
            self._emit(event)


__all__ = ["SensorAgent"]
