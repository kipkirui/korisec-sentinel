"""Playbook Curator agent (§10.3, Phase 3).

Merges successful defenses into detection packs and playbooks.

Responsibilities:
  * Ingest confirmed remediations (patched vulnerabilities, deployed blocks)
  * Merge successful defenses into detection packs (signatures, rules)
  * Version and publish playbooks for community/built-in consumption

Input:  patch-proposals (production), deployment-statuses (deployed), redteam.findings (confirmed)
Output: playbook.updates → consumed by control plane / CI
"""

from __future__ import annotations

from typing import Any, Optional

from pkg.core.identifiers import new_correlation_id, new_uuid, now_iso
from pkg.core.validation import validate_instance
from pkg.bus import publish_validated
from agents.base import AgentBase


class PlaybookCuratorAgent(AgentBase):
    """Curates detection packs from successful defenses."""

    input_topics: list[str] = [
        "patch-proposals",
        "deployment-statuses",
        "redteam.findings",
    ]
    output_topic = "playbook.updates"

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        # Track which proposals have reached production.
        self._remediated: dict[str, dict[str, Any]] = {}

    # ------------------------------------------------------------------ #
    # Detection pack generation
    # ------------------------------------------------------------------ #
    def _build_detection_pack(
        self, remediation: dict[str, Any]
    ) -> dict[str, Any]:
        """Build a detection pack from a remediated vulnerability."""
        hypothesis_id = remediation.get("hypothesis_id", "")
        title = remediation.get("title", "")
        cwe = remediation.get("cwe_or_category", "CWE-670")
        severity = remediation.get("severity", "medium")
        tactics = remediation.get("tactics", [])
        affected = remediation.get("affected_endpoints", [])

        return {
            "pack_id": new_uuid(),
            "title": f"Detection: {title}",
            "description": remediation.get("description", ""),
            "cwe": cwe,
            "severity": severity,
            "tactics": tactics,
            "affected_endpoints": affected,
            "detection_rule": self._detection_rule(cwe, tactics, affected),
            "remediation_id": hypothesis_id,
            "created_at": now_iso(),
        }

    def _detection_rule(
        self, cwe: str, tactics: list[str], endpoints: list[str]
    ) -> dict[str, Any]:
        """Generate a detection rule (YAML/JSON shape) for the pack."""
        rule = {
            "id": new_uuid(),
            "cwe": cwe,
            "tactics": tactics,
            "endpoints": endpoints,
            "condition": "OR",
        }
        if cwe == "CWE-770":  # missing rate limit
            rule["condition"] = (
                f"requests_per_endpoint > 10/min AND endpoint in {endpoints}"
            )
        elif cwe == "CWE-287":  # weak auth
            rule["condition"] = (
                f"missing_authorization_header AND endpoint in {endpoints}"
            )
        elif cwe == "CWE-89":  # SQL injection
            rule["condition"] = (
                f"sqli_pattern_in_body AND endpoint in {endpoints}"
            )
        return rule

    # ------------------------------------------------------------------ #
    # AgentBase API
    # ------------------------------------------------------------------ #
    def handle_event(self, event: dict[str, Any]) -> None:
        """Handle remediation events and publish playbook updates."""
        topic = event.get("topic", "")

        if topic == "deployment-statuses":
            # A patch reached production — curate a detection pack.
            proposal_id = event.get("proposal_id")
            production_status = event.get("production_status")
            if proposal_id and production_status == "deployed":
                remediation = self._remediated.get(proposal_id, {})
                remediation.update(
                    {
                        "proposal_id": proposal_id,
                        "deployed_at": event.get("timestamp", now_iso()),
                    }
                )
                self._remediated[proposal_id] = remediation

                pack = self._build_detection_pack(remediation)
                self.publish(
                    pack,
                    topic=self.output_topic,
                    correlation_id=event.get("correlation_id"),
                )
                print(
                    f"[{self.role}] detection pack {pack['pack_id'][:8]}: "
                    f"{pack['title']} (cwe={pack['cwe']})"
                )

        elif topic == "patch-proposals":
            # Track proposals as they flow through the pipeline.
            proposal_id = event.get("proposal_id")
            if proposal_id:
                self._remediated[proposal_id] = {
                    "hypothesis_id": event.get("hypothesis_id", ""),
                    "title": event.get("title", ""),
                    "cwe_or_category": event.get("cwe_or_category", "CWE-670"),
                    "severity": event.get("risk_level", "medium"),
                    "tactics": [],
                    "affected_endpoints": event.get("affected_endpoints", []),
                    "description": event.get("description", ""),
                }

        elif topic == "redteam.findings":
            # Red-team findings can also generate detection packs.
            campaign = event.get("redteam_campaign", "")
            tactics = event.get("tactics", [])
            severity = event.get("severity", "medium")
            description = event.get("description", "")

            pack = {
                "pack_id": new_uuid(),
                "title": f"Red-team: {campaign}",
                "description": description,
                "cwe": "CWE-670",
                "severity": severity,
                "tactics": tactics,
                "affected_endpoints": [],
                "detection_rule": {
                    "id": new_uuid(),
                    "cwe": "CWE-670",
                    "tactics": tactics,
                    "endpoints": [],
                    "condition": "red_team_confirmed",
                },
                "remediation_id": campaign,
                "created_at": now_iso(),
            }
            self.publish(
                pack,
                topic=self.output_topic,
                correlation_id=event.get("correlation_id"),
            )
            print(
                f"[{self.role}] red-team pack {pack['pack_id'][:8]}: "
                f"{pack['title']} (severity={severity})"
            )


__all__ = ["PlaybookCuratorAgent"]
