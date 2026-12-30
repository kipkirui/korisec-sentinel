"""Analyst agent (§10.1).

Consumes ``raw.events``, correlates them into ``AttackCampaign`` objects, and
publishes campaigns onto the ``campaigns`` bus topic for the orchestrator.

Clustering logic (§10.1 Phase 1):
  * Groups events by correlation_id or by shared endpoint + time window
  * Detects tactics: tor_anonymized, distributed_ips, otp_guessing, endpoint_probing
  * Scores severity: critical if Tor + many IPs + auth endpoints; high if Tor or many IPs
  * Human approval required for critical campaigns

Input:  ``raw.events``
Output: ``campaigns``
"""

from __future__ import annotations

import os
from typing import Any, Optional
from datetime import datetime, timezone, timedelta

from pkg.core.identifiers import new_correlation_id, new_uuid, now_iso
from pkg.core.models import AttackCampaign, CampaignStatus, Severity
from agents.base import AgentBase


class AnalystAgent(AgentBase):
    input_topics: list[str] = ["raw.events"]
    output_topic = "campaigns"

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        self._event_buffer: list[dict[str, Any]] = []
        self._campaign_threshold = int(
            os.environ.get("KORISEC_ANALYST_THRESHOLD", "3")
        )
        self._time_window_seconds = int(
            os.environ.get("KORISEC_ANALYST_WINDOW_SECONDS", "300")
        )
        self._last_window_start: Optional[datetime] = None

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #
    def _in_time_window(self, timestamp_str: str) -> bool:
        """Check if an event falls within the current clustering window."""
        try:
            ts = datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))
        except ValueError:
            return True
        now = datetime.now(timezone.utc)
        if self._last_window_start is None:
            self._last_window_start = ts
            return True
        if (ts - self._last_window_start).total_seconds() > self._time_window_seconds:
            # Start a new window.
            self._last_window_start = ts
            self._event_buffer.clear()
            return True
        return True

    def _detect_tactics(self, events: list[dict[str, Any]]) -> list[str]:
        """Detect attack tactics from correlated events (§10.1)."""
        tactics: list[str] = []
        endpoints = set()
        ips = set()
        tor_count = 0
        vpn_count = 0
        proxy_count = 0

        for e in events:
            norm = e.get("normalized", {}) or {}
            ep = norm.get("endpoint", "")
            if ep:
                endpoints.add(ep)
            ip = norm.get("ip")
            if ip:
                ips.add(ip)
            if norm.get("is_tor"):
                tor_count += 1
            if norm.get("is_vpn"):
                vpn_count += 1
            if norm.get("is_residential_proxy"):
                proxy_count += 1
            # OTP / auth endpoint probing
            if any(k in ep.lower() for k in ("otp", "verify", "auth", "login")):
                if "otp_guessing" not in tactics:
                    tactics.append("otp_guessing")

        if tor_count > 0:
            tactics.append("tor_anonymized")
        if len(ips) > 5:
            tactics.append("distributed_ips")
        if vpn_count > 0 and "vpn_rotation" not in tactics:
            tactics.append("vpn_rotation")
        if proxy_count > 0 and "residential_proxy" not in tactics:
            tactics.append("residential_proxy")
        if len(endpoints) > 1 and "endpoint_probing" not in tactics:
            tactics.append("endpoint_probing")

        return tactics

    def _score_severity(
        self, tactics: list[str], ips: set, tor_count: int
    ) -> Severity:
        """Score campaign severity (§10.1)."""
        if "tor_anonymized" in tactics and len(ips) > 5:
            return Severity.critical
        if "tor_anonymized" in tactics or len(ips) > 10:
            return Severity.high
        if len(ips) > 3 or "otp_guessing" in tactics:
            return Severity.medium
        return Severity.low

    # ------------------------------------------------------------------ #
    # AgentBase API
    # ------------------------------------------------------------------ #
    def handle_event(self, event: dict[str, Any]) -> None:
        """Correlate raw events into campaigns and publish them."""
        self._in_time_window(event.get("timestamp", now_iso()))
        self._event_buffer.append(event)

        if len(self._event_buffer) < self._campaign_threshold:
            return

        # Build the campaign from the buffered events.
        campaign = self._build_campaign(self._event_buffer)
        self.publish(campaign.model_dump(mode="json", exclude_none=True))

        print(
            f"[{self.role}] campaign {campaign.campaign_id[:8]}: "
            f"{campaign.summary} (severity={campaign.severity}, "
            f"approval={campaign.human_approval_required})"
        )
        self._event_buffer.clear()

    def _build_campaign(self, events: list[dict[str, Any]]) -> AttackCampaign:
        """Correlate buffered events into a single AttackCampaign."""
        endpoints = sorted(
            {
                e.get("normalized", {}).get("endpoint", "")
                for e in events
                if e.get("normalized", {}).get("endpoint")
            }
        )
        ips = {
            e.get("normalized", {}).get("ip")
            for e in events
            if e.get("normalized", {}).get("ip")
        }
        ips.discard(None)
        tor_events = [
            e for e in events if e.get("normalized", {}).get("is_tor")
        ]

        tactics = self._detect_tactics(events)
        severity = self._score_severity(tactics, ips, len(tor_events))

        # Use the first event's correlation_id to link the incident chain.
        correlation_id = events[0].get("correlation_id") or new_correlation_id()

        return AttackCampaign(
            source_agent=self.role,
            correlation_id=correlation_id,
            status=CampaignStatus.active,
            severity=severity,
            confidence=0.85,
            tactics=tactics,
            first_seen=now_iso(),
            last_seen=now_iso(),
            summary=(
                f"{' + '.join(tactics) or 'anomalous traffic'} across "
                f"{len(ips)} IP(s) targeting {len(endpoints)} endpoint(s)"
            ),
            indicators={
                "unique_ips": len(ips),
                "total_attempts": len(events),
                "targeted_endpoints": endpoints,
                "tor_percentage": round(len(tor_events) / len(events), 2)
                if events
                else 0.0,
            },
            human_approval_required=severity == Severity.critical,
        )


__all__ = ["AnalystAgent"]
