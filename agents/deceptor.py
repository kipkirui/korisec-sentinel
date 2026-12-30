"""Deceptor (honeypot) agent (§10.1).

Redirects highest-risk traffic to honeypots and publishes ``HoneypotActivity``
onto the ``honeypot.activity`` bus topic.

Input:  ``campaigns`` (high-severity, critical campaigns)
Output: ``honeypot.activity``
"""

from __future__ import annotations

from typing import Any

from pkg.core.identifiers import new_correlation_id, new_uuid, now_iso
from pkg.core.models import HoneypotActivity
from agents.base import AgentBase


class DeceptorAgent(AgentBase):
    input_topics: list[str] = ["campaigns"]
    output_topic = "honeypot.activity"

    def handle_event(self, event: dict[str, Any]) -> None:
        severity = event.get("severity", "medium")
        if severity not in ("high", "critical"):
            return  # only redirect high-risk traffic

        campaign_id = event.get("campaign_id") or event.get("correlation_id")
        original_ip = (event.get("indicators") or {}).get("unique_ips", 0)
        original_ip = str(original_ip) if original_ip else "unknown"

        activity = HoneypotActivity(
            source_agent=self.role,
            correlation_id=new_correlation_id(),
            campaign_id=campaign_id,
            original_ip=original_ip,
            actions_observed=["redirect_to_quarantine", "canary_credential_seeded"],
            canary_triggered=severity == "critical",
            notes="High-severity campaign redirected to honeypot quarantine",
        )
        self.publish(activity.model_dump(mode="json", exclude_none=True))
        print(f"[{self.role}] redirected campaign {campaign_id[:8]} "
              f"(severity={severity}, canary={activity.canary_triggered})")


__all__ = ["DeceptorAgent"]
