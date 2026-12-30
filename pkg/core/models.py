"""Pydantic models mirroring the JSON Schemas in ``schemas/`` (Appendix A).

These models are used to construct and type-check KoriSec bus messages before
they are validated against the canonical JSON Schema in :mod:`pkg.core.validation`.
Field names, required fields, enums, and ``additionalProperties: false`` match
the schemas exactly.
"""

from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Any, List, Optional
from uuid import uuid4

from pydantic import BaseModel, ConfigDict, Field

from .identifiers import new_correlation_id, new_uuid, now_iso


class CommonMetadata(BaseModel):
    """The metadata block common to most KoriSec objects (§15.1, Appendix A.1).

    ``extra='forbid'`` enforces ``additionalProperties: false`` from the schema.
    ``id``/``timestamp``/``correlation_id`` are auto-generated so constructing
    a new object only requires ``source_agent``.
    """

    model_config = ConfigDict(extra="forbid")

    id: str = Field(default_factory=new_uuid)
    timestamp: str = Field(default_factory=now_iso)
    source_agent: str
    correlation_id: str = Field(default_factory=new_correlation_id)
    tenant_id: Optional[str] = None
    confidence: Optional[float] = Field(default=None, ge=0, le=1)
    version: str = "1.0"


# Internal base shared by every domain model; mirrors CommonMetadata fields.
_CoreBase = CommonMetadata


# ---------------------------------------------------------------------------
# Enums
# ---------------------------------------------------------------------------


class RawEventType(str, Enum):
    AuthAttempt = "AuthAttempt"
    TrafficAnomaly = "TrafficAnomaly"
    FingerprintSeen = "FingerprintSeen"
    EndpointProbe = "EndpointProbe"
    RateLimitHit = "RateLimitHit"
    Other = "Other"


class CampaignStatus(str, Enum):
    active = "active"
    contained = "contained"
    remediated = "remediated"
    false_positive = "false_positive"


class Severity(str, Enum):
    low = "low"
    medium = "medium"
    high = "high"
    critical = "critical"


class DefenseActionType(str, Enum):
    ip_block = "ip_block"
    cidr_block = "cidr_block"
    fingerprint_block = "fingerprint_block"
    rate_limit_update = "rate_limit_update"
    waf_rule = "waf_rule"
    honeypot_redirect = "honeypot_redirect"
    session_invalidate = "session_invalidate"


class DefenseActionStatus(str, Enum):
    pending = "pending"
    approved = "approved"
    executing = "executing"
    completed = "completed"
    failed = "failed"
    rolled_back = "rolled_back"


class HypothesisStatus(str, Enum):
    proposed = "proposed"
    confirmed = "confirmed"
    rejected = "rejected"
    fixed = "fixed"


class PatchStatus(str, Enum):
    draft = "draft"
    pr_opened = "pr_opened"
    ci_passed = "ci_passed"
    canary = "canary"
    production = "production"
    rolled_back = "rolled_back"


class CIStatus(str, Enum):
    pending = "pending"
    success = "success"
    failure = "failure"


class CanaryStatus(str, Enum):
    not_started = "not_started"
    running = "running"
    healthy = "healthy"
    unhealthy = "unhealthy"


class ProductionStatus(str, Enum):
    not_deployed = "not_deployed"
    deployed = "deployed"
    rolled_back = "rolled_back"


# ---------------------------------------------------------------------------
# Phase 1 objects
# ---------------------------------------------------------------------------


class _Normalized(BaseModel):
    """Normalized envelope of a RawEvent.

    ``additionalProperties: true`` in the schema, so extra keys are allowed.
    """

    model_config = ConfigDict(extra="allow")

    endpoint: str
    timestamp_observed: str
    ip: Optional[str] = None
    asn: Optional[int] = None
    geo: Optional[dict[str, Any]] = None
    is_tor: Optional[bool] = None
    is_residential_proxy: Optional[bool] = None
    is_vpn: Optional[bool] = None
    user_agent: Optional[str] = None
    tls_fingerprint: Optional[str] = None
    fingerprint_hash: Optional[str] = None
    method: Optional[str] = None
    user_id_or_identifier: Optional[str] = None
    success: Optional[bool] = None
    status_code: Optional[int] = None
    additional_headers: Optional[dict[str, Any]] = None


class RawEvent(_CoreBase):
    model_config = ConfigDict(extra="forbid")

    event_type: RawEventType
    raw: dict[str, Any] = Field(default_factory=dict)
    normalized: _Normalized


class AttackCampaign(_CoreBase):
    # confidence is required by the AttackCampaign schema (Appendix A.3),
    # overriding the optional base field.
    confidence: float = Field(ge=0, le=1)

    campaign_id: str = Field(default_factory=new_uuid)
    status: CampaignStatus = CampaignStatus.active
    tactics: List[str] = Field(default_factory=list)
    severity: Severity
    first_seen: Optional[str] = None
    last_seen: Optional[str] = None
    summary: Optional[str] = None
    indicators: dict[str, Any] = Field(default_factory=dict)
    related_event_ids: List[str] = Field(default_factory=list)
    recommended_actions: List[dict[str, Any]] = Field(default_factory=list)
    current_blocks: List[dict[str, Any]] = Field(default_factory=list)
    human_approval_required: bool = False


class DefenseAction(_CoreBase):
    action_id: str = Field(default_factory=new_uuid)
    campaign_id: str
    action_type: DefenseActionType
    parameters: dict[str, Any] = Field(default_factory=dict)
    status: DefenseActionStatus = DefenseActionStatus.pending
    requires_human_approval: bool = False
    executed_at: Optional[str] = None
    result: dict[str, Any] = Field(default_factory=dict)


class HoneypotActivity(_CoreBase):
    campaign_id: str
    honeypot_session_id: str = Field(default_factory=new_uuid)
    original_ip: Optional[str] = None
    actions_observed: List[str] = Field(default_factory=list)
    canary_triggered: bool = False
    notes: Optional[str] = None


# ---------------------------------------------------------------------------
# Phase 2 objects
# ---------------------------------------------------------------------------


class _RelevantFile(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    start_line: Optional[int] = None
    end_line: Optional[int] = None
    snippet: Optional[str] = None
    symbols: List[str] = Field(default_factory=list)


class CodeContext(_CoreBase):
    query: str
    repository: str
    commit_sha: Optional[str] = None
    relevant_files: List[_RelevantFile] = Field(default_factory=list)
    call_graph_summary: Optional[str] = None
    related_configs: List[str] = Field(default_factory=list)
    recent_changes: List[dict[str, Any]] = Field(default_factory=list)


class VulnerabilityHypothesis(_CoreBase):
    # confidence is required by the VulnerabilityHypothesis schema (Appendix A.7).
    confidence: float = Field(ge=0, le=1)

    hypothesis_id: str = Field(default_factory=new_uuid)
    campaign_id: str
    title: str
    description: Optional[str] = None
    severity: Severity
    affected_endpoints: List[str] = Field(default_factory=list)
    evidence: dict[str, Any] = Field(default_factory=dict)
    suggested_fix_direction: Optional[str] = None
    cwe_or_category: Optional[str] = None
    status: HypothesisStatus = HypothesisStatus.proposed


class _FileChange(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    diff: str
    change_type: str  # add | modify | delete


class _TestAdded(BaseModel):
    model_config = ConfigDict(extra="forbid")

    path: str
    description: Optional[str] = None


class PatchProposal(_CoreBase):
    proposal_id: str = Field(default_factory=new_uuid)
    hypothesis_id: str
    campaign_id: str
    title: str
    description: Optional[str] = None
    branch_name: Optional[str] = None
    files_changed: List[_FileChange] = Field(default_factory=list)
    tests_added: List[_TestAdded] = Field(default_factory=list)
    risk_level: Severity = Severity.low
    requires_human_review: bool = True
    status: PatchStatus = PatchStatus.draft


class DeploymentStatus(_CoreBase):
    proposal_id: str
    pr_url: Optional[str] = None
    ci_status: CIStatus = CIStatus.pending
    canary_status: CanaryStatus = CanaryStatus.not_started
    production_status: ProductionStatus = ProductionStatus.not_deployed
    metrics_after_deploy: dict[str, Any] = Field(default_factory=dict)
    rollback_reason: Optional[str] = None
