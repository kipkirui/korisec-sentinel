"""Deployment and validation agent (§10.2, Phase 2).

PR → CI → canary → production with rollback.

Responsibilities:
  * Forge and CI integration; health and security metric checks post-deploy
  * Auto-rollback on anomaly; notify orchestrator on remediated

Input:  patch-proposals
Output: deployment-statuses → consumed by Orchestrator / campaign update
"""

from __future__ import annotations

import os
from typing import Any, Optional

from pkg.core.identifiers import new_correlation_id, new_uuid, now_iso
from pkg.core.models import DeploymentStatus, CIStatus, CanaryStatus, ProductionStatus
from pkg.core.validation import validate_instance
from pkg.bus import publish_validated
from agents.base import AgentBase


class DeploymentAgent(AgentBase):
    """Deploys patch proposals through CI → canary → production."""

    input_topics: list[str] = ["patch-proposals"]
    output_topic = "deployment-statuses"

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._ci_base = os.getenv("KORISEC_CI_BASE", "http://ci:8080")
        self._deployed: set[str] = set()  # proposal_ids already deployed

    # ------------------------------------------------------------------ #
    # Deployment pipeline
    # ------------------------------------------------------------------ #
    def _run_ci(self, proposal: dict[str, Any]) -> CIStatus:
        """Run CI for a patch proposal (stub; Phase 2: real forge integration)."""
        # Phase 2: call GitHub Actions / GitLab CI / Forge API.
        # For now, simulate a pass.
        risk = proposal.get("risk_level", "medium")
        if risk == "critical":
            return CIStatus.failure
        return CIStatus.success

    def _run_canary(self, proposal: dict[str, Any]) -> CanaryStatus:
        """Run canary deployment (stub)."""
        risk = proposal.get("risk_level", "medium")
        if risk in ("high", "critical"):
            return CanaryStatus.unhealthy
        return CanaryStatus.healthy

    def _deploy_production(self, proposal: dict[str, Any]) -> ProductionStatus:
        """Deploy to production (stub)."""
        return ProductionStatus.deployed

    # ------------------------------------------------------------------ #
    # AgentBase API
    # ------------------------------------------------------------------ #
    def handle_event(self, event: dict[str, Any]) -> None:
        """Handle a patch proposal and publish a deployment status."""
        proposal_id = event.get("proposal_id")
        if not proposal_id:
            return

        # Avoid duplicate deployments.
        if proposal_id in self._deployed:
            return

        ci_status = self._run_ci(event)
        deployment = DeploymentStatus(
            id=new_uuid(),
            source_agent=self.role,
            correlation_id=new_correlation_id(),
            proposal_id=proposal_id,
            timestamp=now_iso(),
            pr_url=f"https://github.com/org/repo/pull/{abs(hash(proposal_id)) % 10000}",
            ci_status=ci_status,
        )

        # Only proceed to canary/production if CI passed.
        if ci_status == CIStatus.success:
            canary_status = self._run_canary(event)
            deployment.canary_status = canary_status

            if canary_status == CanaryStatus.healthy:
                prod_status = self._deploy_production(event)
                deployment.production_status = prod_status
        else:
            deployment.canary_status = CanaryStatus.not_started

        payload = deployment.model_dump(mode="json", exclude_none=True)
        validate_instance(payload, "deployment-status.json")
        self.publish(payload)

        self._deployed.add(proposal_id)
        print(
            f"[{self.role}] deployment {proposal_id[:8]}: "
            f"ci={deployment.ci_status}, canary={deployment.canary_status}, "
            f"prod={deployment.production_status}"
        )


__all__ = ["DeploymentAgent"]
