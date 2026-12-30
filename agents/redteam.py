"""Red-Teamer agent (§10.3, Phase 3).

Scheduled offensive campaigns against the protected environment.
Findings flow into playbooks for defensive hardening.

Responsibilities:
  * Run red-team simulations using unconstrained models (policy-consented)
  * Generate attack traces matching real swarm patterns (OTP guessing, proxy rotation, …)
  * Feed confirmed findings to the Playbook Curator

Input:  redteam.schedule  (scheduled campaigns)
Output: redteam.findings → consumed by Playbook Curator + Hypothesis
"""

from __future__ import annotations

import os
from typing import Any, Optional

from pkg.core.identifiers import new_correlation_id, new_uuid, now_iso
from pkg.core.validation import validate_instance
from pkg.bus import publish_validated
from agents.base import AgentBase


class RedTeamerAgent(AgentBase):
    """Simulates attacker swarms to validate defenses."""

    input_topics: list[str] = ["redteam.schedule"]
    output_topic = "redteam.findings"

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._campaigns: list[str] = []
        campaigns_env = os.getenv("KORISEC_REDTEAM_CAMPAIGNS", "")
        if campaigns_env:
            self._campaigns = [c.strip() for c in campaigns_env.split(",") if c.strip()]

    @property
    def _enabled(self) -> bool:
        return os.getenv("KORISEC_REDTEAM_ENABLED", "false").lower() == "true"

    # ------------------------------------------------------------------ #
    # Attack simulation
    # ------------------------------------------------------------------ #
    def _simulate_campaign(self, campaign_name: str) -> list[dict[str, Any]]:
        """Simulate an attack campaign and return findings."""
        findings: list[dict[str, Any]] = []

        # Phase 3: red-team scenarios modeled on §4 reference scenario.
        scenarios = {
            "distributed_otp_guessing": {
                "tactics": ["distributed_otp_guessing", "ip_rotation"],
                "severity": "high",
                "description": "Simulated distributed OTP guessing across rotating IPs",
            },
            "firewall_bypass": {
                "tactics": ["firewall_bypass", "vpn_rotation"],
                "severity": "critical",
                "description": "Simulated firewall bypass via new VPN exit",
            },
            "endpoint_probing": {
                "tactics": ["endpoint_probing", "logic_flaw"],
                "severity": "medium",
                "description": "Simulated focused probing of application endpoints",
            },
        }

        scenario = scenarios.get(
            campaign_name,
            {
                "tactics": ["generic_probing"],
                "severity": "low",
                "description": f"Simulated campaign: {campaign_name}",
            },
        )

        findings.append(
            {
                "campaign_name": campaign_name,
                "tactics": scenario["tactics"],
                "severity": scenario["severity"],
                "description": scenario["description"],
                "findings": [
                    {
                        "type": "defense_gap",
                        "description": f"No active block detected for {campaign_name}",
                        "severity": scenario["severity"],
                    }
                ],
            }
        )
        return findings

    # ------------------------------------------------------------------ #
    # AgentBase API
    # ------------------------------------------------------------------ #
    def handle_event(self, event: dict[str, Any]) -> None:
        """Handle a redteam.schedule event and publish findings."""
        if not self._enabled:
            print(f"[{self.role}] red-teaming disabled (set KORISEC_REDTEAM_ENABLED=true)")
            return

        campaign_name = event.get("campaign_name") or ""
        correlation_id = event.get("correlation_id") or new_correlation_id()

        campaigns = [campaign_name] if campaign_name else self._campaigns
        if not campaigns:
            return

        for name in campaigns:
            for finding in self._simulate_campaign(name):
                payload = {
                    "id": new_uuid(),
                    "timestamp": now_iso(),
                    "source_agent": self.role,
                    "correlation_id": correlation_id,
                    "event_type": "Other",
                    "normalized": {
                        "endpoint": name,
                        "timestamp_observed": now_iso(),
                    },
                    "raw": {
                        "redteam_campaign": name,
                        "tactics": finding["tactics"],
                        "severity": finding["severity"],
                        "description": finding["description"],
                        "sub_findings": finding["findings"],
                    },
                }
                validate_instance(payload, "raw-event.json")  # reuse schema shape
                self.publish(
                    payload,
                    topic=self.output_topic,
                    correlation_id=correlation_id,
                )
            print(
                f"[{self.role}] red-team campaign '{name}': {len(self._simulate_campaign(name))} finding(s)"
            )


__all__ = ["RedTeamerAgent"]
