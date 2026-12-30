"""Contract tests: Pydantic models mirror Appendix A schemas and validate."""

from __future__ import annotations

import sys
import os

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "..", "pkg"))

import pytest

from core.models import (  # noqa: E402
    RawEvent,
    AttackCampaign,
    DefenseAction,
    HoneypotActivity,
    CodeContext,
    VulnerabilityHypothesis,
    PatchProposal,
    DeploymentStatus,
)
from core.validation import validate_instance, SchemaError  # noqa: E402


def _round_trip(model_cls, kwargs, schema_name):
    """Instantiate a model, dump to JSON, validate against its schema."""
    instance = model_cls(**kwargs)
    payload = instance.model_dump(mode="json", exclude_none=True)
    validated = validate_instance(payload, schema_name)
    return validated


def test_raw_event_round_trip():
    _round_trip(
        RawEvent,
        {
            "source_agent": "sensor.auth",
            "event_type": "AuthAttempt",
            "normalized": {
                "endpoint": "/auth/verify-otp",
                "timestamp_observed": "2026-12-30T10:00:00Z",
                "ip": "1.2.3.4",
                "is_tor": True,
            },
        },
        "raw-event.json",
    )


def test_attack_campaign_round_trip():
    _round_trip(
        AttackCampaign,
        {
            "source_agent": "analyst.cluster",
            "severity": "high",
            "confidence": 0.92,
            "tactics": ["distributed_otp_guessing", "tor_anonymized"],
        },
        "attack-campaign.json",
    )


def test_defense_action_round_trip():
    _round_trip(
        DefenseAction,
        {
            "source_agent": "blocker.x",
            "campaign_id": "11111111-1111-1111-1111-111111111111",
            "action_type": "ip_block",
            "parameters": {"ip": "1.2.3.4"},
        },
        "defense-action.json",
    )


def test_honeypot_activity_round_trip():
    _round_trip(
        HoneypotActivity,
        {
            "source_agent": "deceptor.y",
            "campaign_id": "11111111-1111-1111-1111-111111111111",
            "original_ip": "1.2.3.4",
            "canary_triggered": True,
        },
        "honeypot-activity.json",
    )


def test_code_context_round_trip():
    _round_trip(
        CodeContext,
        {
            "source_agent": "sentinel.x",
            "query": "route /auth/verify-otp",
            "repository": "git@github.com:org/app.git",
        },
        "code-context.json",
    )


def test_vulnerability_hypothesis_round_trip():
    _round_trip(
        VulnerabilityHypothesis,
        {
            "source_agent": "hypothesis.y",
            "campaign_id": "11111111-1111-1111-1111-111111111111",
            "title": "rate limit scoped to IP only",
            "confidence": 0.85,
            "severity": "high",
            "status": "proposed",
        },
        "vulnerability-hypothesis.json",
    )


def test_patch_proposal_round_trip():
    _round_trip(
        PatchProposal,
        {
            "source_agent": "patcher.z",
            "hypothesis_id": "22222222-2222-2222-2222-222222222222",
            "campaign_id": "11111111-1111-1111-1111-111111111111",
            "title": "add per-endpoint rate limit",
            "status": "draft",
        },
        "patch-proposal.json",
    )


def test_deployment_status_round_trip():
    _round_trip(
        DeploymentStatus,
        {
            "source_agent": "deployment.w",
            "proposal_id": "33333333-3333-3333-3333-333333333333",
        },
        "deployment-status.json",
    )


def test_validation_rejects_bad_payload():
    from core.validation import validate_instance

    with pytest.raises(SchemaError):
        validate_instance({"foo": "bar"}, "raw-event.json")


def test_enum_fields_reject_invalid_values():
    with pytest.raises(Exception):
        RawEvent(
            source_agent="sensor.x",
            event_type="NotARealEventType",  # type: ignore[arg-type]
            normalized={"endpoint": "/x", "timestamp_observed": "2026-12-30T10:00:00Z"},
        )
