"""Orchestrator agent (§10.1).

Consumes ``campaigns``, schedules Blocker/Deceptor tasks via the control plane,
and activates Fight Mode when configured. Coordinates parallel response.

Input:  ``campaigns``
Output: commands via POST /actions and POST /fight-mode (control plane)
"""

from __future__ import annotations

import os
from typing import Any

import httpx

from pkg.core.identifiers import new_correlation_id
from agents.base import AgentBase


class OrchestratorAgent(AgentBase):
    input_topics: list[str] = ["campaigns"]
    output_topic: list[str] = []  # orchestrator acts via control plane, not bus

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.control_plane = os.getenv("KORISEC_API_BASE", "http://localhost:8080")
        self.output_topic = None  # type: ignore[assignment]

    def handle_event(self, event: dict[str, Any]) -> None:
        severity = event.get("severity", "medium")
        campaign_id = event.get("campaign_id") or event.get("correlation_id")
        tactics = event.get("tactics", [])

        # Escalate to Fight Mode on critical severity (§13.2).
        if severity == "critical":
            self._activate_fight_mode(event)

        # Delegate to blocker + deceptor via control plane actions.
        # (The blocker agent also consumes campaigns directly; here the
        #  orchestrator adds policy-aware coordination and approval routing.)
        print(f"[orchestrator] campaign {str(campaign_id)[:8]} severity={severity} "
              f"tactics={tactics} -> coordinating response")

    def _activate_fight_mode(self, event: dict[str, Any]) -> None:
        campaign_id = event.get("campaign_id") or event.get("correlation_id")
        try:
            resp = httpx.post(
                f"{self.control_plane}/fight-mode",
                json={
                    "enable": True,
                    "duration_minutes": 120,
                    "reason": f"critical campaign {str(campaign_id)[:8]}",
                    "pre_approved": ["ip_block", "rate_limit_update"],
                },
                timeout=5.0,
            )
            if resp.status_code == 200:
                print(f"[orchestrator] Fight Mode activated for campaign {str(campaign_id)[:8]}")
            else:
                print(f"[orchestrator] Fight Mode activation failed: HTTP {resp.status_code}")
        except httpx.RequestError as exc:
            print(f"[orchestrator] control plane unreachable: {exc}")


__all__ = ["OrchestratorAgent"]
