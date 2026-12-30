"""Notifier / human-interface agent (§10.1).

Listens for campaigns needing approval and pending defense actions, and emits
concise operator summaries. In Phase 0 it logs summaries; Phase 1 pushes to
Slack/email/PagerDuty plugins.

Input:  ``campaigns``, ``defense.actions``
"""

from __future__ import annotations

from agents.base import AgentBase


class NotifierAgent(AgentBase):
    input_topics: list[str] = ["campaigns", "defense.actions"]
    output_topic: list[str] = []  # notifier is a sink; no output topic

    def __init__(self, **kwargs):
        super().__init__(**kwargs)
        # output_topic unused for a sink; keep base happy.
        self.output_topic = None  # type: ignore[assignment]

    def handle_event(self, event: dict[str, Any]) -> None:
        topic = event.get("topic", "unknown")
        if topic == "campaigns":
            self._notify_campaign(event)
        elif topic == "defense.actions":
            self._notify_action(event)

    def _notify_campaign(self, event: dict[str, Any]) -> None:
        cid = event.get("campaign_id") or event.get("correlation_id")
        summary = event.get("summary", "no summary")
        severity = event.get("severity", "unknown")
        approval = event.get("human_approval_required", False)
        print(f"[notifier] ALERT campaign {str(cid)[:8]}: {summary} "
              f"[severity={severity}, human_approval={approval}]")

    def _notify_action(self, event: dict[str, Any]) -> None:
        action_id = event.get("action_id")
        action_type = event.get("action_type")
        status = event.get("status")
        params = event.get("parameters", {})
        print(f"[notifier] action {str(action_id)[:8]}: {action_type} -> {status} "
              f"(params={params})")


__all__ = ["NotifierAgent"]
