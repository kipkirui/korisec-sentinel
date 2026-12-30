"""Code-defense API routes (§20.8, Phase 2+).

Endpoints:
  POST   /code/query              → CodeContext job (Sentinel)
  GET    /code/context/{id}       → retrieved CodeContext
  GET    /hypotheses              → list VulnerabilityHypothesis (?campaign_id=)
  GET    /patches                 → list PatchProposal
  GET    /patches/{proposal_id}   → PatchProposal diff + PR URL + status
  GET    /deployments/{proposal_id} → DeploymentStatus for a proposal

Phase 1 security gate (§21.7):
  * Mutating endpoints require a Bearer API key (§20 auth)

Phase 2: Mutating endpoints publish to the event bus so the Sentinel /
Hypothesis / Patcher / Deployment agents can consume the work.
"""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status

from deps import get_audit, get_bus
from api.auth_deps import require_automation
from pkg.core.bus import Event
from pkg.core.identifiers import new_correlation_id, new_uuid, now_iso
from pkg.core.models import (
    CodeContext,
    DeploymentStatus,
    PatchProposal,
    VulnerabilityHypothesis,
)
from pkg.core.validation import SchemaError, validate_instance
from pkg.bus import publish_validated

router = APIRouter()

# ---------------------------------------------------------------------------
# In-memory Phase 0 job store
# ---------------------------------------------------------------------------
_contexts: dict[str, CodeContext] = {}
_hypotheses: dict[str, VulnerabilityHypothesis] = {}
_patches: dict[str, PatchProposal] = {}
_deployments: dict[str, DeploymentStatus] = {}


# ---------------------------------------------------------------------------
# POST /code/query
# ---------------------------------------------------------------------------
@router.post("/code/query", status_code=status.HTTP_202_ACCEPTED)
async def code_query(
    body: dict[str, Any],
    bus=Depends(get_bus),
    audit=Depends(get_audit),
    _key=Depends(require_automation),
):
    """Body: { "query", "repository?" } → CodeContext job.

    Accepts a code-intelligence query, publishes a code.query event to the bus
    for the Sentinel agent, and returns a context id the caller can poll at
    GET /code/context/{id}.
    """
    query = body.get("query")
    repository = body.get("repository")
    if not query:
        raise HTTPException(status_code=400, detail="query is required")
    if not repository:
        raise HTTPException(status_code=400, detail="repository is required")

    context = CodeContext(
        id=new_uuid(),
        source_agent="control-plane",
        correlation_id=new_correlation_id(),
        query=query,
        repository=repository,
        timestamp=now_iso(),
    )
    _contexts[context.id] = context

    # Publish to the bus for the Sentinel agent (§20.8, Phase 2).
    bus_event = Event(
        topic="code.queries",
        payload=context.model_dump(mode="json", exclude_none=True),
        correlation_id=context.correlation_id,
    )
    try:
        publish_validated(bus, bus_event)
    except SchemaError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    from pkg.core.identifiers import new_uuid as _new_uuid
    from pkg.audit.writer import AuditEntry

    audit.write(
        AuditEntry(
            id=_new_uuid(),
            timestamp=now_iso(),
            actor=body.get("source_agent", "sentinel"),
            action="code.query",
            target=context.id,
            result="accepted",
            correlation_id=context.correlation_id,
            details={"query": query, "repository": repository},
        )
    )

    return {
        "id": context.id,
        "correlation_id": context.correlation_id,
        "status": "pending",
        "query": context.query,
        "repository": context.repository,
    }


# ---------------------------------------------------------------------------
# GET /code/context/{id}
# ---------------------------------------------------------------------------
@router.get("/code/context/{context_id}")
async def code_context(context_id: str):
    context = _contexts.get(context_id)
    if context is None:
        raise HTTPException(status_code=404, detail="code context not found")
    return context.model_dump(mode="json", exclude_none=True)


# ---------------------------------------------------------------------------
# GET /hypotheses  (?campaign_id=)
# ---------------------------------------------------------------------------
@router.get("/hypotheses")
async def list_hypotheses(campaign_id: Optional[str] = Query(None)):
    items = list(_hypotheses.values())
    if campaign_id:
        items = [h for h in items if h.campaign_id == campaign_id]
    return {
        "hypotheses": [h.model_dump(mode="json", exclude_none=True) for h in items],
        "count": len(items),
    }


# ---------------------------------------------------------------------------
# POST /hypotheses  (used internally by Hypothesis agent; exposed for tests)
# ---------------------------------------------------------------------------
@router.post("/hypotheses", status_code=status.HTTP_201_CREATED)
async def create_hypothesis(
    body: dict[str, Any],
    bus=Depends(get_bus),
    audit=Depends(get_audit),
    _key=Depends(require_automation),
):
    try:
        hypothesis = VulnerabilityHypothesis(**body)
    except Exception as exc:  # pydantic validation
        raise HTTPException(status_code=400, detail=f"invalid hypothesis: {exc}") from exc
    _hypotheses[hypothesis.hypothesis_id] = hypothesis

    # Publish to the bus for the Patcher agent (§20.8, Phase 2).
    bus_event = Event(
        topic="vulnerability-hypotheses",
        payload=hypothesis.model_dump(mode="json", exclude_none=True),
        correlation_id=hypothesis.correlation_id,
    )
    try:
        publish_validated(bus, bus_event)
    except SchemaError:
        pass  # bus best-effort

    from pkg.core.identifiers import new_uuid as _new_uuid
    from pkg.audit.writer import AuditEntry

    audit.write(
        AuditEntry(
            id=_new_uuid(),
            timestamp=now_iso(),
            actor=hypothesis.source_agent,
            action="hypothesis.create",
            target=hypothesis.hypothesis_id,
            result="created",
            correlation_id=hypothesis.correlation_id,
            details={
                "campaign_id": hypothesis.campaign_id,
                "title": hypothesis.title,
                "severity": hypothesis.severity,
                "status": hypothesis.status,
            },
        )
    )
    return hypothesis.model_dump(mode="json", exclude_none=True)


# ---------------------------------------------------------------------------
# GET /patches
# ---------------------------------------------------------------------------
@router.get("/patches")
async def list_patches():
    return {
        "patches": [p.model_dump(mode="json", exclude_none=True) for p in _patches.values()],
        "count": len(_patches),
    }


# ---------------------------------------------------------------------------
# GET /patches/{proposal_id}
# ---------------------------------------------------------------------------
@router.get("/patches/{proposal_id}")
async def get_patch(proposal_id: str):
    for p in _patches.values():
        if p.proposal_id == proposal_id:
            return p.model_dump(mode="json", exclude_none=True)
    raise HTTPException(status_code=404, detail="patch proposal not found")


# ---------------------------------------------------------------------------
# POST /patches  (used internally by Patcher agent; exposed for tests)
# ---------------------------------------------------------------------------
@router.post("/patches", status_code=status.HTTP_201_CREATED)
async def create_patch(
    body: dict[str, Any],
    bus=Depends(get_bus),
    audit=Depends(get_audit),
    _key=Depends(require_automation),
):
    try:
        patch = PatchProposal(**body)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"invalid patch proposal: {exc}") from exc
    _patches[patch.proposal_id] = patch
    # Seed a deployment record linking back to this proposal.
    _deployments[patch.proposal_id] = DeploymentStatus(
        id=new_uuid(),
        source_agent="deployment",
        correlation_id=patch.correlation_id,
        proposal_id=patch.proposal_id,
        timestamp=now_iso(),
    )

    # Publish to the bus for the Deployment agent (§20.8, Phase 2).
    bus_event = Event(
        topic="patch-proposals",
        payload=patch.model_dump(mode="json", exclude_none=True),
        correlation_id=patch.correlation_id,
    )
    try:
        publish_validated(bus, bus_event)
    except SchemaError:
        pass  # bus best-effort

    from pkg.audit.writer import AuditEntry

    audit.write(
        AuditEntry(
            id=new_uuid(),
            timestamp=now_iso(),
            actor=patch.source_agent,
            action="patch.create",
            target=patch.proposal_id,
            result="created",
            correlation_id=patch.correlation_id,
            details={
                "campaign_id": patch.campaign_id,
                "hypothesis_id": patch.hypothesis_id,
                "title": patch.title,
                "risk_level": patch.risk_level,
                "status": patch.status,
            },
        )
    )
    return patch.model_dump(mode="json", exclude_none=True)


# ---------------------------------------------------------------------------
# GET /deployments/{proposal_id}
# ---------------------------------------------------------------------------
@router.get("/deployments/{proposal_id}")
async def get_deployment(proposal_id: str):
    deployment = _deployments.get(proposal_id)
    if deployment is None:
        raise HTTPException(status_code=404, detail="deployment not found")
    return deployment.model_dump(mode="json", exclude_none=True)
