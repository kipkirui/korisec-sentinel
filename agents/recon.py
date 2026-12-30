"""Recon agent (§10.3, Phase 3).

Attack-surface mapping and misconfiguration discovery.

Responsibilities:
  * Map exposed endpoints, ports, and services across protected repos
  * Discover misconfigurations (open CORS, missing auth, weak headers)
  * Feed findings into the hypothesis pipeline as vulnerability leads

Input:  recon.scan  (scheduled or on-demand)
Output: recon.findings → consumed by Hypothesis agent
"""

from __future__ import annotations

import os
from typing import Any, Optional

from pkg.core.identifiers import new_correlation_id, new_uuid, now_iso
from pkg.core.validation import validate_instance
from pkg.bus import publish_validated
from agents.base import AgentBase


class ReconAgent(AgentBase):
    """Maps attack surface and discovers misconfigurations."""

    input_topics: list[str] = ["recon.scan"]
    output_topic = "recon.findings"

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._repos: list[str] = []
        repo_env = os.getenv("KORISEC_RECON_REPOS", "")
        if repo_env:
            self._repos = [r.strip() for r in repo_env.split(",") if r.strip()]

    # ------------------------------------------------------------------ #
    # Surface mapping
    # ------------------------------------------------------------------ #
    def _map_routes(self, repository: str) -> list[dict[str, Any]]:
        """Discover routes/endpoints in a repository (stub; Phase 3: real AST)."""
        findings: list[dict[str, Any]] = []
        # Phase 3: integrate with Sentinel's index or direct git scanning.
        # Here we emit a placeholder finding per configured repo.
        findings.append(
            {
                "repository": repository,
                "finding_type": "exposed_endpoint",
                "severity": "medium",
                "description": f"Route surface mapped for {repository}",
                "evidence": {"repo": repository},
            }
        )
        return findings

    def _check_misconfigs(self, repository: str) -> list[dict[str, Any]]:
        """Check for common misconfigurations."""
        findings: list[dict[str, Any]] = []
        # Placeholder checks — Phase 3: integrate with actual scanners.
        findings.append(
            {
                "repository": repository,
                "finding_type": "missing_rate_limit",
                "severity": "high",
                "description": f"No rate-limit middleware detected in {repository}",
                "evidence": {"repo": repository, "check": "rate_limit_middleware"},
            }
        )
        findings.append(
            {
                "repository": repository,
                "finding_type": "open_cors",
                "severity": "medium",
                "description": f"Potentially open CORS policy in {repository}",
                "evidence": {"repo": repository, "check": "cors_policy"},
            }
        )
        return findings

    # ------------------------------------------------------------------ #
    # AgentBase API
    # ------------------------------------------------------------------ #
    def handle_event(self, event: dict[str, Any]) -> None:
        """Handle a recon.scan event and publish findings."""
        repo = event.get("repository") or ""
        scan_id = event.get("scan_id") or new_uuid()
        correlation_id = event.get("correlation_id") or new_correlation_id()

        repos = [repo] if repo else self._repos
        if not repos:
            return

        all_findings: list[dict[str, Any]] = []
        for r in repos:
            all_findings.extend(self._map_routes(r))
            all_findings.extend(self._check_misconfigs(r))

        # Publish each finding as a separate event for the hypothesis pipeline.
        for finding in all_findings:
            payload = {
                "id": new_uuid(),
                "timestamp": now_iso(),
                "source_agent": self.role,
                "correlation_id": correlation_id,
                "event_type": "Other",
                "normalized": {
                    "endpoint": finding.get("repository", ""),
                    "timestamp_observed": now_iso(),
                },
                "raw": {
                    "scan_id": scan_id,
                    "repository": finding["repository"],
                    "finding_type": finding["finding_type"],
                    "severity": finding["severity"],
                    "description": finding["description"],
                    "evidence": finding["evidence"],
                },
            }
            validate_instance(payload, "raw-event.json")
            self.publish(payload, topic=self.output_topic, correlation_id=correlation_id)

        print(
            f"[{self.role}] scan {scan_id[:8]}: {len(all_findings)} finding(s) "
            f"across {len(repos)} repo(s)"
        )


__all__ = ["ReconAgent"]
