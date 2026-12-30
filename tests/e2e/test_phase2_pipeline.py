"""Phase 2 end-to-end tests: code-defense agent pipeline.

Verifies: code.query → Sentinel → Hypothesis → Patcher → Deployment
"""

from __future__ import annotations

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", ".."))

from pkg.bus import MemoryBus  # noqa: E402
from pkg.memory import MemoryStore  # noqa: E402
from agents.sentinel import SentinelAgent  # noqa: E402
from agents.hypothesis import HypothesisAgent  # noqa: E402
from agents.patcher import PatcherAgent  # noqa: E402
from agents.deployment import DeploymentAgent  # noqa: E402


def _payload_of(event):
    return event["payload"] if isinstance(event, dict) and "payload" in event else event


def test_sentinel_code_context():
    """Sentinel: code.query → CodeContext."""
    bus = MemoryBus()
    store = MemoryStore()
    sentinel = SentinelAgent(role="sentinel", bus=bus, store=store)

    # Create a temp repo with a route for the sentinel to index.
    import tempfile
    from pathlib import Path
    tmp = Path(tempfile.mkdtemp())
    (tmp / "app.py").write_text(
        'from flask import Flask\napp = Flask(__name__)\n\n@app.route("/auth/verify-otp")\ndef verify_otp():\n    pass\n'
    )

    # Manually index and query.
    index = sentinel.index_repository(str(tmp))
    assert "/auth/verify-otp" in index.route_map
    assert len(index.route_map["/auth/verify-otp"]) == 1
    assert index.route_map["/auth/verify-otp"][0]["function"] == "verify_otp"
    print("Sentinel: route map OK")


def test_sentinel_handle_event():
    """Sentinel: handle_event publishes code.contexts."""
    bus = MemoryBus()
    store = MemoryStore()
    sentinel = SentinelAgent(role="sentinel", bus=bus, store=store)

    # Pre-index a repo so the query finds it.
    import tempfile
    from pathlib import Path
    tmp = Path(tempfile.mkdtemp())
    (tmp / "app.py").write_text(
        'from flask import Flask\napp = Flask(__name__)\n\n@app.route("/auth/verify-otp")\ndef verify_otp():\n    pass\n'
    )
    sentinel.index_repository(str(tmp))

    sentinel.handle_event({
        "topic": "code.queries",
        "query": "route /auth/verify-otp handler",
        "repository": str(tmp),
        "correlation_id": "corr-123",
    })
    contexts = bus.events_for("code.contexts")
    assert len(contexts) == 1
    ctx = _payload_of(contexts[0])
    assert ctx["query"] == "route /auth/verify-otp handler"
    assert len(ctx["relevant_files"]) >= 1
    print("Sentinel: handle_event publishes code.contexts OK")


def test_hypothesis_from_context():
    """Hypothesis: code.contexts → vulnerability-hypotheses."""
    bus = MemoryBus()
    store = MemoryStore()
    hypothesis_agent = HypothesisAgent(role="hypothesis", bus=bus, store=store)

    # Feed a code context.
    hypothesis_agent.handle_event({
        "topic": "code.contexts",
        "correlation_id": "corr-456",
        "payload": {
            "repository": "git@github.com:org/app.git",
            "query": "missing rate limit on /auth/verify-otp",
            "relevant_files": [
                {"path": "app/auth.py", "snippet": "def verify_otp()", "start_line": 1, "end_line": 5}
            ],
            "call_graph_summary": "route /auth/verify-otp → verify_otp",
            "related_configs": ["settings.py"],
        },
    })

    # Now feed a campaign referencing the same endpoint.
    hypothesis_agent.handle_event({
        "topic": "campaigns",
        "campaign_id": "camp-789",
        "correlation_id": "corr-456",
        "severity": "high",
        "tactics": ["otp_guessing", "tor_anonymized"],
        "indicators": {
            "targeted_endpoints": ["/auth/verify-otp"],
            "unique_ips": 50,
        },
    })

    hyps = bus.events_for("vulnerability-hypotheses")
    assert len(hyps) == 1
    hyp = _payload_of(hyps[0])
    assert hyp["campaign_id"] == "camp-789"
    assert hyp["severity"] in ("low", "medium", "high", "critical")
    assert hyp["status"] == "proposed"
    print("Hypothesis: publishes vulnerability-hypotheses OK")


def test_patcher_proposal():
    """Patcher: vulnerability-hypotheses → patch-proposals."""
    bus = MemoryBus()
    store = MemoryStore()
    patcher = PatcherAgent(role="patcher", bus=bus, store=store)

    patcher.handle_event({
        "topic": "vulnerability-hypotheses",
        "hypothesis_id": "hyp-101",
        "campaign_id": "camp-789",
        "title": "missing rate limit in git@github.com:org/app.git",
        "description": "Query: missing rate limit on /auth/verify-otp",
        "severity": "high",
        "cwe_or_category": "CWE-770",
        "affected_endpoints": ["/auth/verify-otp"],
        "status": "proposed",
    })

    patches = bus.events_for("patch-proposals")
    assert len(patches) == 1
    patch = _payload_of(patches[0])
    assert patch["hypothesis_id"] == "hyp-101"
    assert patch["campaign_id"] == "camp-789"
    assert patch["risk_level"] in ("low", "medium", "high", "critical")
    assert patch["status"] == "draft"
    assert len(patch["files_changed"]) >= 1
    assert len(patch["tests_added"]) >= 1
    print("Patcher: publishes patch-proposals OK")


def test_deployment_status():
    """Deployment: patch-proposals → deployment-statuses."""
    bus = MemoryBus()
    store = MemoryStore()
    deployment = DeploymentAgent(role="deployment", bus=bus, store=store)

    deployment.handle_event({
        "topic": "patch-proposals",
        "proposal_id": "prop-202",
        "hypothesis_id": "hyp-101",
        "campaign_id": "camp-789",
        "title": "Security fix: missing rate limit in git@github.com:org/app.git",
        "risk_level": "low",
        "status": "draft",
    })

    deploys = bus.events_for("deployment-statuses")
    assert len(deploys) == 1
    dep = _payload_of(deploys[0])
    assert dep["proposal_id"] == "prop-202"
    assert dep["ci_status"] in ("pending", "success", "failure")
    assert dep["canary_status"] in ("not_started", "running", "healthy", "unhealthy")
    assert dep["production_status"] in ("not_deployed", "deployed", "rolled_back")
    print("Deployment: publishes deployment-statuses OK")


def test_full_phase2_pipeline():
    """Full Phase 2 pipeline: code.query → sentinel → hypothesis → patcher → deployment."""
    bus = MemoryBus()
    store = MemoryStore()

    sentinel = SentinelAgent(role="sentinel", bus=bus, store=store)
    hypothesis_agent = HypothesisAgent(role="hypothesis", bus=bus, store=store)
    patcher = PatcherAgent(role="patcher", bus=bus, store=store)
    deployment = DeploymentAgent(role="deployment", bus=bus, store=store)

    # Set up a repo for the sentinel.
    import tempfile
    from pathlib import Path
    tmp = Path(tempfile.mkdtemp())
    (tmp / "app.py").write_text(
        'from flask import Flask\napp = Flask(__name__)\n\n@app.route("/auth/verify-otp")\ndef verify_otp():\n    pass\n'
    )
    sentinel.index_repository(str(tmp))

    # 1. Sentinel: code query → context.
    sentinel.handle_event({
        "topic": "code.queries",
        "query": "route /auth/verify-otp rate limiting",
        "repository": str(tmp),
        "correlation_id": "corr-pipeline",
    })
    contexts = bus.events_for("code.contexts")
    assert len(contexts) == 1
    ctx = _payload_of(contexts[0])
    assert ctx["repository"] == str(tmp)

    # 2. Hypothesis: context + campaign → hypothesis.
    hypothesis_agent.handle_event({
        "topic": "code.contexts",
        "payload": ctx,
        "correlation_id": "corr-pipeline",
    })
    hypothesis_agent.handle_event({
        "topic": "campaigns",
        "campaign_id": "camp-pipeline",
        "correlation_id": "corr-pipeline",
        "severity": "high",
        "tactics": ["otp_guessing", "tor_anonymized"],
        "indicators": {
            "targeted_endpoints": ["/auth/verify-otp"],
            "unique_ips": 100,
        },
    })
    hyps = bus.events_for("vulnerability-hypotheses")
    assert len(hyps) == 1
    hyp = _payload_of(hyps[0])

    # 3. Patcher: hypothesis → patch.
    patcher.handle_event({
        "topic": "vulnerability-hypotheses",
        **hyp,
    })
    patches = bus.events_for("patch-proposals")
    assert len(patches) == 1
    patch = _payload_of(patches[0])

    # 4. Deployment: patch → deployment status.
    deployment.handle_event({
        "topic": "patch-proposals",
        **patch,
    })
    deploys = bus.events_for("deployment-statuses")
    assert len(deploys) == 1
    dep = _payload_of(deploys[0])

    print("Full Phase 2 pipeline: code.query → sentinel → hypothesis → patcher → deployment OK")
