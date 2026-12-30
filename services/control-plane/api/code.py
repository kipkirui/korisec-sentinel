"""Code-defense API routes (§20.8, Phase 2+).

Endpoints:
  POST   /code/query              → CodeContext job (Sentinel)
  GET    /code/context/{id}       → retrieved CodeContext
  GET    /hypotheses              → list VulnerabilityHypothesis (?campaign_id=)
  GET    /patches                 → list PatchProposal
  GET    /patches/{proposal_id}   → PatchProposal diff + PR URL + status
  GET    /deployments/{proposal_id} → DeploymentStatus for a proposal

Phase 0 implementation keeps an in-memory job store; Phase 2 wires these to
the Sentinel / Hypothesis / Patcher / Deployment agents.
"""

from __future__ import annotations

from typing import Any, Optional

from fastapi import APIRouter, Depends, HTTPException, Query, status

from pkg.core.identifiers import new_correlation_id, new_uuid, now_iso
from pkg.core.models import (
    CodeContext,
    DeploymentStatus,
    PatchProposal,
    VulnerabilityHypothesis,
)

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
async def code_query(body: dict[str, Any]):
    """Body: { "query", "repository?" } → CodeContext job.

    Accepts a code-intelligence query and returns a context id the caller can
    poll at GET /code/context/{id}. The actual Sentinel indexing/run happens
    in Phase 2.
    """
    query = body.get("query")
    repository = body.get("repository")
    if not query:
        raise HTTPException(status_code=400, detail="query is required")
    if not repository:
        raise HTTPException(status_code=400, detail="repository is required")

    context = CodeContext(
        id=new_uuid(),
        source_agent="sentinel",
        correlation_id=new_correlation_id(),
        query=query,
        repository=repository,
        timestamp=now_iso(),
    )
    _contexts[context.id] = context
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
async def create_hypothesis(body: dict[str, Any]):
    try:
        hypothesis = VulnerabilityHypothesis(**body)
    except Exception as exc:  # pydantic validation
        raise HTTPException(status_code=400, detail=f"invalid hypothesis: {exc}") from exc
    _hypotheses[hypothesis.hypothesis_id] = hypothesis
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
async def create_patch(body: dict[str, Any]):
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
