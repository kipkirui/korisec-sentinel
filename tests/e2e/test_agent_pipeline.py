"""End-to-end tests: full agent pipeline over the in-memory bus.

Verifies the Phase 1 flow: sensor → analyst → blocker/deceptor/notifier/orchestrator.
"""

from __future__ import annotations

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from pkg.bus import MemoryBus  # noqa: E402
from pkg.memory import MemoryStore  # noqa: E402
from agents.sensor import SensorAgent  # noqa: E402
from agents.analyst import AnalystAgent  # noqa: E402
from agents.deceptor import DeceptorAgent  # noqa: E402
from agents.notifier import NotifierAgent  # noqa: E402
from agents.orchestrator import OrchestratorAgent  # noqa: E402


def _payload_of(event):
    return event["payload"] if isinstance(event, dict) and "payload" in event else event


def test_full_agent_pipeline():
    bus = MemoryBus()
    store = MemoryStore()

    # 1. Sensor emits raw events.
    sensor = SensorAgent(role="sensor", bus=bus, store=store)
    sensor.handle_event({})
    sensor.handle_event({})
    raws = bus.events_for("raw.events")
    assert len(raws) == 2

    # 2. Analyst correlates into a campaign.
    analyst = AnalystAgent(role="analyst", bus=bus, store=store)
    analyst._campaign_threshold = 2
    for ev in raws:
        analyst.handle_event(_payload_of(ev))
    campaigns = bus.events_for("campaigns")
    assert len(campaigns) == 1
    cp = _payload_of(campaigns[0])
    assert cp["status"] == "active"
    assert cp["severity"] in ("low", "medium", "high", "critical")

    # 3. Deceptor redirects high-severity campaigns.
    deceptor = DeceptorAgent(role="deceptor", bus=bus, store=store)
    for c in campaigns:
        deceptor.handle_event(_payload_of(c))
    honeypot = bus.events_for("honeypot.activity")
    if cp["severity"] in ("high", "critical"):
        assert len(honeypot) == 1

    # 4. Notifier consumes campaigns + honeypot activity (no exceptions).
    notifier = NotifierAgent(role="notifier", bus=bus, store=store)
    for c in campaigns:
        notifier.handle_event(_payload_of(c))
    for h in honeypot:
        notifier.handle_event(_payload_of(h))

    # 5. Orchestrator coordinates (no exceptions, Fight Mode only on critical).
    orch = OrchestratorAgent(role="orchestrator", bus=bus, store=store)
    for c in campaigns:
        orch.handle_event(_payload_of(c))

    # Guardrail: human_approval_required == (severity == critical)
    assert cp["human_approval_required"] == (cp["severity"] == "critical")
