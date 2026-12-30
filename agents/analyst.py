"""Analyst agent (§10.1).

Consumes ``raw.events``, correlates them into ``AttackCampaign`` objects, and
publishes campaigns onto the ``campaigns`` bus topic for the orchestrator.

Input:  ``raw.events``
Output: ``campaigns``
"""

from __future__ import annotations

from typing import Any

from pkg.core.identifiers import new_correlation_id, new_uuid, now_iso
from pkg.core.models import AttackCampaign, CampaignStatus, Severity
from agents.base import AgentBase


class AnalystAgent(AgentBase):
    input_topics: list[str] = ["raw.events"]
    output_topic = "campaigns"

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._event_buffer: list[dict[str, Any]] = []
        self._campaign_threshold = 3  # events needed to form a campaign

    def handle_event(self, event: dict[str, Any]) -> None:
        self._event_buffer.append(event)
        if len(self._event_buffer) < self._campaign_threshold:
            return

        # Correlate buffered events into one campaign (§15.2).
        endpoints = sorted({e.get("normalized", {}).get("endpoint", "") for e in self._event_buffer})
        ips = {e.get("normalized", {}).get("ip") for e in self._event_buffer if e.get("normalized", {}).get("ip")}
        tor_events = [e for e in self._event_buffer if e.get("normalized", {}).get("is_tor")]

        tactics = []
        if tor_events:
            tactics.append("tor_anonymized")
        if len(ips) > 5:
            tactics.append("distributed_ips")
        if any("otp" in ep.lower() or "verify" in ep.lower() for ep in endpoints):
            tactics.append("otp_guessing")

        severity = Severity.high if tor_events or len(ips) > 5 else Severity.medium

        campaign = AttackCampaign(
            source_agent=self.role,
            correlation_id=new_correlation_id(),
            status=CampaignStatus.active,
            severity=severity,
            confidence=0.85,
            tactics=tactics,
            first_seen=now_iso(),
            last_seen=now_iso(),
            summary=f"{' + '.join(tactics) or 'anomalous traffic'} across {len(ips)} IPs "
                    f"targeting {len(endpoints)} endpoint(s)",
            indicators={
                "unique_ips": len(ips),
                "total_attempts": len(self._event_buffer),
                "targeted_endpoints": endpoints,
                "tor_percentage": round(len(tor_events) / len(self._event_buffer), 2) if self._event_buffer else 0.0,
            },
            human_approval_required=severity == Severity.critical,
        )

        self.publish(campaign.model_dump(mode="json", exclude_none=True))
        print(f"[{self.role}] campaign {campaign.campaign_id[:8]}: {campaign.summary} "
              f"(severity={campaign.severity}, approval={campaign.human_approval_required})")
        self._event_buffer.clear()


__all__ = ["AnalystAgent"]
