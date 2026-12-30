"""Phase 2 hardening tests: patcher guardrails, deployment failure paths."""

from __future__ import annotations

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from pkg.bus import MemoryBus  # noqa: E402
from pkg.memory import MemoryStore  # noqa: E402
from pkg.core.models import (  # noqa: E402
    PatchProposal,
    DeploymentStatus,
    Severity,
    PatchStatus,
    CIStatus,
    CanaryStatus,
    ProductionStatus,
)
from pkg.core.validation import validate_instance, SchemaError  # noqa: E402
from agents.patcher import PatcherAgent  # noqa: E402
from agents.deployment import DeploymentAgent  # noqa: E402


def _payload_of(event):
    return event["payload"] if isinstance(event, dict) and "payload" in event else event


def test_patcher_flags_high_risk_paths():
    """Patcher: auth/payment/data paths require human review."""
    bus = MemoryBus()
    store = MemoryStore()
    patcher = PatcherAgent(role="patcher", bus=bus, store=store)

    patch = patcher._generate_patch({
        "hypothesis_id": "h-1",
        "campaign_id": "c-1",
        "title": "weak auth on login endpoint",
        "description": "missing authentication check",
        "severity": "high",
        "cwe_or_category": "CWE-287",
        "affected_endpoints": ["/auth/login"],
        "status": "proposed",
    })
    assert patch["requires_human_review"] is True
    assert patch["risk_level"] == "high"

    patch2 = patcher._generate_patch({
        "hypothesis_id": "h-2",
        "campaign_id": "c-1",
        "title": "typo in readme",
        "description": "fix typo",
        "severity": "low",
        "cwe_or_category": "CWE-670",
        "affected_endpoints": [],
        "status": "proposed",
    })
    assert patch2["requires_human_review"] is False


def test_patcher_diff_line_cap():
    """Patcher: patches exceeding max diff lines raise ValueError."""
    bus = MemoryBus()
    store = MemoryStore()
    patcher = PatcherAgent(role="patcher", bus=bus, store=store)
    patcher._max_diff_lines = 5

    try:
        patcher._generate_patch({
            "hypothesis_id": "h-3",
            "campaign_id": "c-1",
            "title": "missing rate limit",
            "description": "add rate limiting",
            "severity": "medium",
            "cwe_or_category": "CWE-770",
            "affected_endpoints": ["/api/data"],
            "status": "proposed",
        })
        assert False, "expected ValueError for oversized patch"
    except ValueError as exc:
        assert "max diff lines" in str(exc)


def test_patch_proposal_round_trip():
    """PatchProposal validates against its schema."""
    patch = PatchProposal(
        source_agent="patcher.x",
        hypothesis_id="h-1",
        campaign_id="c-1",
        title="fix rate limit",
        status=PatchStatus.draft,
        risk_level=Severity.medium,
    )
    payload = patch.model_dump(mode="json", exclude_none=True)
    validated = validate_instance(payload, "patch-proposal.json")
    assert validated["status"] == "draft"
    assert validated["risk_level"] == "medium"


def test_deployment_ci_failure_no_canary():
    """Deployment: CI failure skips canary and production."""
    bus = MemoryBus()
    store = MemoryStore()
    deployment = DeploymentAgent(role="deployment", bus=bus, store=store)

    deployment.handle_event({
        "topic": "patch-proposals",
        "proposal_id": "prop-fail",
        "hypothesis_id": "h-1",
        "campaign_id": "c-1",
        "title": "critical fix",
        "risk_level": "critical",
        "status": "draft",
    })

    deploys = bus.events_for("deployment-statuses")
    assert len(deploys) == 1
    dep = _payload_of(deploys[0])
    assert dep["ci_status"] == "failure"
    assert dep["canary_status"] == "not_started"
    assert dep["production_status"] == "not_deployed"


def test_deployment_status_round_trip():
    """DeploymentStatus validates against its schema."""
    dep = DeploymentStatus(
        source_agent="deployment.x",
        proposal_id="prop-1",
        ci_status=CIStatus.success,
        canary_status=CanaryStatus.healthy,
        production_status=ProductionStatus.deployed,
    )
    payload = dep.model_dump(mode="json", exclude_none=True)
    validated = validate_instance(payload, "deployment-status.json")
    assert validated["ci_status"] == "success"
    assert validated["production_status"] == "deployed"
