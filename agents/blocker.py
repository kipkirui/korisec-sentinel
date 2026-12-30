"""Blocker agent (§10.1).

Consumes ``campaigns`` and executes ``DefenseAction`` objects through the
control plane API so every block passes the policy engine (§13). The blocker
never calls WAF/firewall APIs directly — it goes through §20.5.

Input:  ``campaigns``
Output: ``defense.actions`` (bus) + POST /actions (control plane)
"""

from __future__ import annotations

import os
from typing import Any

import httpx

from pkg.core.identifiers import new_uuid
from pkg.core.models import DefenseAction, DefenseActionType
from agents.base import AgentBase


class BlockerAgent(AgentBase):
    input_topics: list[str] = ["campaigns"]
    output_topic = "defense.actions"

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self.control_plane = os.getenv("KORISEC_API_BASE", "http://localhost:8080")

    def handle_event(self, event: dict[str, Any]) -> None:
        campaign_id = event.get("campaign_id") or event.get("correlation_id")
        tactics = event.get("tactics", [])
        severity = event.get("severity", "medium")
        endpoints = (event.get("indicators") or {}).get("targeted_endpoints", [])
        ips = (event.get("indicators") or {}).get("unique_ips", 0)

        # Decide action based on campaign characteristics (§10.1 Phase 1).
        actions = []
        if "tor_anonymized" in tactics or "distributed_ips" in tactics:
            # Distributed attack → rate-limit the targeted endpoints.
            for ep in endpoints:
                actions.append(("rate_limit_update", {"endpoint": ep, "limit": "10/min"}))
            if ips > 5:
                actions.append(("ip_block", {"ip": "0.0.0.0/0", "note": "tor exit aggregate"}))
        elif "otp_guessing" in tactics:
            actions.append(("rate_limit_update", {"endpoint": "/auth/verify-otp", "limit": "5/min"}))

        for action_type, parameters in actions:
            self._submit_action(action_type, parameters, campaign_id)

    def _submit_action(self, action_type: str, parameters: dict[str, Any],
                       campaign_id: str) -> None:
        payload = {
            "source_agent": self.role,
            "campaign_id": campaign_id,
            "action_type": action_type,
            "parameters": parameters,
        }
        try:
            resp = httpx.post(f"{self.control_plane}/actions", json=payload, timeout=5.0)
            if resp.status_code == 202:
                result = resp.json()
                print(f"[{self.role}] {action_type} -> {result['status']} "
                      f"(requires_approval={result.get('requires_human_approval')}): {result.get('reason')}")
                # Publish to bus so other agents observe the action.
                da = DefenseAction(
                    source_agent=self.role,
                    campaign_id=campaign_id,
                    action_type=DefenseActionType(action_type),
                    parameters=parameters,
                )
                self.publish(da.model_dump(exclude_none=True))
            else:
                print(f"[{self.role}] {action_type} rejected: HTTP {resp.status_code} {resp.text[:120]}")
        except httpx.RequestError as exc:
            print(f"[{self.role}] control plane unreachable: {exc}")


__all__ = ["BlockerAgent"]
