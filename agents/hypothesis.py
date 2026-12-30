"""Vulnerability Hypothesis agent (§10.2, Phase 2).

During live attacks, explains probing and proposes concrete vulnerabilities.

Responsibilities:
  * Join campaign telemetry with CodeContext
  * Rank hypotheses (missing rate limit, logic flaw, weak auth, …)
  * Request more runtime evidence when needed

Input:  code.contexts + campaigns
Output: vulnerability-hypotheses → consumed by Patcher agent
"""

from __future__ import annotations

from typing import Any, Optional

from pkg.core.identifiers import new_correlation_id, new_uuid, now_iso
from pkg.core.models import VulnerabilityHypothesis, Severity, HypothesisStatus
from pkg.core.validation import validate_instance
from pkg.bus import publish_validated
from agents.base import AgentBase


class HypothesisAgent(AgentBase):
    """Proposes vulnerability hypotheses from campaign + code context."""

    input_topics: list[str] = ["code.contexts", "campaigns"]
    output_topic = "vulnerability-hypotheses"

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        # Pending code contexts keyed by correlation_id.
        self._contexts: dict[str, dict[str, Any]] = {}
        # Hypotheses already proposed for a campaign (avoid duplicates).
        self._proposed: dict[str, str] = {}  # campaign_id -> hypothesis title

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #
    def _rank_severity(
        self, tactics: list[str], endpoints: list[str], confidence: float
    ) -> tuple[Severity, float]:
        """Rank hypothesis severity and confidence."""
        sev = Severity.medium
        conf = confidence

        if "tor_anonymized" in tactics and len(endpoints) > 1:
            sev = Severity.critical
            conf = min(conf + 0.1, 1.0)
        elif "tor_anonymized" in tactics:
            sev = Severity.high
            conf = min(conf + 0.05, 1.0)
        elif "distributed_ips" in tactics:
            sev = Severity.high
            conf = min(conf + 0.05, 1.0)

        # Auth/OTP endpoints are higher risk.
        if any("otp" in e.lower() or "auth" in e.lower() or "login" in e.lower() for e in endpoints):
            if sev == Severity.medium:
                sev = Severity.high
            conf = min(conf + 0.05, 1.0)

        return sev, conf

    def _propose_from_context(
        self, campaign_id: str, context: dict[str, Any]
    ) -> Optional[dict[str, Any]]:
        """Propose a hypothesis from a CodeContext."""
        query = context.get("query", "")
        relevant_files = context.get("relevant_files", [])
        call_graph = context.get("call_graph_summary", "")
        related_configs = context.get("related_configs", [])

        # Determine the tactic from the query/code context.
        tactics = []
        if "rate_limit" in call_graph.lower() or "rate" in query.lower():
            tactics.append("missing_rate_limit")
        if "auth" in query.lower() or "otp" in query.lower():
            tactics.append("weak_auth")
        if any("sql" in f.get("snippet", "").lower() for f in relevant_files):
            tactics.append("sql_injection")
        if any("config" in c.lower() for c in related_configs):
            tactics.append("misconfiguration")

        if not tactics:
            tactics.append("logic_flaw")

        endpoints = [f.get("path", "") for f in relevant_files]
        severity, confidence = self._rank_severity(tactics, endpoints, 0.7)

        title = f"{' + '.join(tactics)} in {context.get('repository', 'unknown repo')}"
        description = (
            f"Query: {query}\n"
            f"Call graph: {call_graph}\n"
            f"Relevant files: {', '.join(f.get('path', '') for f in relevant_files)}\n"
            f"Related configs: {', '.join(related_configs)}"
        )

        return {
            "title": title,
            "description": description,
            "severity": severity,
            "confidence": confidence,
            "affected_endpoints": endpoints,
            "evidence": {
                "repository": context.get("repository"),
                "commit_sha": context.get("commit_sha"),
                "relevant_files": relevant_files,
                "call_graph_summary": call_graph,
                "related_configs": related_configs,
            },
            "suggested_fix_direction": self._suggest_fix(tactics),
            "cwe_or_category": self._cwe(tactics),
            "status": HypothesisStatus.proposed,
        }

    def _suggest_fix(self, tactics: list[str]) -> str:
        if "missing_rate_limit" in tactics:
            return "add per-endpoint rate limiting"
        if "weak_auth" in tactics:
            return "strengthen authentication checks"
        if "sql_injection" in tactics:
            return "use parameterized queries"
        if "misconfiguration" in tactics:
            return "review and harden configuration"
        return "review and patch the affected code path"

    def _cwe(self, tactics: list[str]) -> str:
        mapping = {
            "missing_rate_limit": "CWE-770",
            "weak_auth": "CWE-287",
            "sql_injection": "CWE-89",
            "misconfiguration": "CWE-16",
            "logic_flaw": "CWE-670",
        }
        for t in tactics:
            if t in mapping:
                return mapping[t]
        return "CWE-670"

    # ------------------------------------------------------------------ #
    # AgentBase API
    # ------------------------------------------------------------------ #
    def handle_event(self, event: dict[str, Any]) -> None:
        """Handle code.contexts and campaigns; propose hypotheses."""
        topic = event.get("topic", "")

        if topic == "code.contexts":
            # Store the code context keyed by correlation_id.
            cid = event.get("correlation_id")
            if cid:
                self._contexts[cid] = event.get("payload", event)

        elif topic == "campaigns":
            campaign_id = event.get("campaign_id") or event.get("correlation_id")
            if not campaign_id or campaign_id in self._proposed:
                return

            # Find the best matching code context for this campaign.
            context = self._best_context(campaign_id, event)
            if not context:
                return

            proposal = self._propose_from_context(campaign_id, context)
            if not proposal:
                return

            hypothesis = VulnerabilityHypothesis(
                id=new_uuid(),
                source_agent=self.role,
                correlation_id=new_correlation_id(),
                campaign_id=campaign_id,
                timestamp=now_iso(),
                **proposal,
            )

            payload = hypothesis.model_dump(mode="json", exclude_none=True)
            validate_instance(payload, "vulnerability-hypothesis.json")
            self.publish(payload)

            self._proposed[campaign_id] = hypothesis.title
            print(
                f"[{self.role}] hypothesis {hypothesis.hypothesis_id[:8]}: "
                f"{hypothesis.title} (severity={hypothesis.severity})"
            )

    def _best_context(
        self, campaign_id: str, campaign: dict[str, Any]
    ) -> Optional[dict[str, Any]]:
        """Find the most relevant code context for a campaign."""
        # Match by correlation_id first.
        if campaign_id in self._contexts:
            return self._contexts[campaign_id]

        # Match by campaign endpoints vs code context query.
        endpoints = (campaign.get("indicators") or {}).get("targeted_endpoints", [])
        best: Optional[dict[str, Any]] = None
        best_score = 0

        for cid, entry in self._contexts.items():
            # entry is the context data (payload already unwrapped).
            query = entry.get("query", "").lower()
            score = sum(1 for ep in endpoints if ep.lower() in query)
            if score > best_score:
                best_score = score
                best = entry

        return best


__all__ = ["HypothesisAgent"]
