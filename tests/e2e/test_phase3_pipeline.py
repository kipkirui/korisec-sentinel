"""Phase 3 end-to-end tests: Recon, Red-Teamer, Playbook Curator agents."""

from __future__ import annotations

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from pkg.bus import MemoryBus  # noqa: E402
from pkg.memory import MemoryStore  # noqa: E402
from agents.recon import ReconAgent  # noqa: E402
from agents.redteam import RedTeamerAgent  # noqa: E402
from agents.playbook import PlaybookCuratorAgent  # noqa: E402


def _payload_of(event):
    return event["payload"] if isinstance(event, dict) and "payload" in event else event


def test_recon_findings():
    """Recon: scan → recon.findings with route mapping + misconfigs."""
    bus = MemoryBus()
    store = MemoryStore()
    recon = ReconAgent(role="recon", bus=bus, store=store)

    recon.handle_event({
        "topic": "recon.scan",
        "repository": "git@github.com:org/app.git",
        "scan_id": "scan-001",
        "correlation_id": "corr-recon",
    })

    findings = bus.events_for("recon.findings")
    assert len(findings) == 3  # route + 2 misconfigs per repo
    for f in findings:
        payload = _payload_of(f)
        raw = payload["raw"]
        assert raw["repository"] == "git@github.com:org/app.git"
        assert raw["finding_type"] in ("exposed_endpoint", "missing_rate_limit", "open_cors")
        assert raw["severity"] in ("low", "medium", "high", "critical")
    print("Recon: publishes findings OK")


def test_redteam_disabled_by_default():
    """Red-Teamer: disabled unless KORISEC_REDTEAM_ENABLED=true."""
    bus = MemoryBus()
    store = MemoryStore()
    redteam = RedTeamerAgent(role="redteam", bus=bus, store=store)

    redteam.handle_event({
        "topic": "redteam.schedule",
        "campaign_name": "distributed_otp_guessing",
        "correlation_id": "corr-redteam",
    })

    findings = bus.events_for("redteam.findings")
    assert len(findings) == 0  # disabled by default
    print("Red-Teamer: disabled by default OK")


def test_redteam_enabled():
    """Red-Teamer: enabled produces findings."""
    import os
    os.environ["KORISEC_REDTEAM_ENABLED"] = "true"
    bus = MemoryBus()
    store = MemoryStore()
    redteam = RedTeamerAgent(role="redteam", bus=bus, store=store)

    redteam.handle_event({
        "topic": "redteam.schedule",
        "campaign_name": "distributed_otp_guessing",
        "correlation_id": "corr-redteam",
    })

    findings = bus.events_for("redteam.findings")
    assert len(findings) == 1
    payload = _payload_of(findings[0])
    raw = payload["raw"]
    assert raw["redteam_campaign"] == "distributed_otp_guessing"
    assert "distributed_otp_guessing" in raw["tactics"]
    assert raw["severity"] == "high"
    del os.environ["KORISEC_REDTEAM_ENABLED"]
    print("Red-Teamer: enabled produces findings OK")


def test_playbook_from_deployment():
    """Playbook Curator: deployment-statuses → playbook.updates."""
    bus = MemoryBus()
    store = MemoryStore()
    curator = PlaybookCuratorAgent(role="playbook", bus=bus, store=store)

    # First, feed a patch proposal to track it.
    curator.handle_event({
        "topic": "patch-proposals",
        "proposal_id": "prop-1",
        "hypothesis_id": "h-1",
        "title": "missing rate limit on verify-otp",
        "description": "add per-endpoint rate limiting",
        "cwe_or_category": "CWE-770",
        "severity": "high",
        "risk_level": "high",
        "affected_endpoints": ["/auth/verify-otp"],
        "status": "draft",
    })

    # Then, feed a deployed deployment status.
    curator.handle_event({
        "topic": "deployment-statuses",
        "proposal_id": "prop-1",
        "production_status": "deployed",
        "correlation_id": "corr-playbook",
    })

    packs = bus.events_for("playbook.updates")
    assert len(packs) == 1
    payload = _payload_of(packs[0])
    assert payload["cwe"] == "CWE-770"
    assert "/auth/verify-otp" in payload["affected_endpoints"]
    assert "detection_rule" in payload
    print("Playbook Curator: publishes detection pack OK")


def test_playbook_from_redteam():
    """Playbook Curator: redteam.findings → playbook.updates."""
    bus = MemoryBus()
    store = MemoryStore()
    curator = PlaybookCuratorAgent(role="playbook", bus=bus, store=store)

    curator.handle_event({
        "topic": "redteam.findings",
        "redteam_campaign": "firewall_bypass",
        "tactics": ["firewall_bypass", "vpn_rotation"],
        "severity": "critical",
        "description": "Firewall bypass via new VPN exit",
        "correlation_id": "corr-playbook-rt",
    })

    packs = bus.events_for("playbook.updates")
    assert len(packs) == 1
    payload = _payload_of(packs[0])
    assert payload["title"] == "Red-team: firewall_bypass"
    assert payload["severity"] == "critical"
    assert "firewall_bypass" in payload["tactics"]
    print("Playbook Curator: red-team pack OK")


def test_full_phase3_pipeline():
    """Full Phase 3 pipeline: recon → redteam → playbook."""
    bus = MemoryBus()
    store = MemoryStore()

    recon = ReconAgent(role="recon", bus=bus, store=store)
    redteam = RedTeamerAgent(role="redteam", bus=bus, store=store)
    curator = PlaybookCuratorAgent(role="playbook", bus=bus, store=store)

    # Enable red-teaming for the test.
    import os
    os.environ["KORISEC_REDTEAM_ENABLED"] = "true"

    # Recon scan.
    recon.handle_event({
        "topic": "recon.scan",
        "repository": "git@github.com:org/app.git",
        "scan_id": "scan-001",
        "correlation_id": "corr-p3",
    })

    # Red-team campaign.
    redteam.handle_event({
        "topic": "redteam.schedule",
        "campaign_name": "firewall_bypass",
        "correlation_id": "corr-p3",
    })

    # A deployed patch triggers a playbook pack.
    curator.handle_event({
        "topic": "patch-proposals",
        "proposal_id": "prop-p3",
        "hypothesis_id": "h-p3",
        "title": "firewall bypass fix",
        "description": "add WAF rule for VPN exit",
        "cwe_or_category": "CWE-770",
        "severity": "critical",
        "risk_level": "critical",
        "affected_endpoints": ["/admin/*"],
        "status": "draft",
    })
    curator.handle_event({
        "topic": "deployment-statuses",
        "proposal_id": "prop-p3",
        "production_status": "deployed",
        "correlation_id": "corr-p3",
    })

    recon_findings = bus.events_for("recon.findings")
    redteam_findings = bus.events_for("redteam.findings")
    playbook_packs = bus.events_for("playbook.updates")

    assert len(recon_findings) == 3
    assert len(redteam_findings) == 1
    assert len(playbook_packs) >= 1  # at least the deployment pack

    del os.environ["KORISEC_REDTEAM_ENABLED"]
    print("Full Phase 3 pipeline: recon → redteam → playbook OK")
