"""KoriSec shared memory client (§9 / Phase 0 agent skeleton).

Short-term memory: recent events, active campaigns, in-flight actions.
Long-term memory: audit log, campaign history (append-only store).

This module defines the store interfaces and a fully in-memory
implementation usable for tests, local dev, and air-gapped runs. A
Postgres-backed implementation can be added later against the same
interfaces without changing agent code.
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from typing import Any, Optional

from ..core.models import (
    AttackCampaign,
    RawEvent,
    DefenseAction,
    HoneypotActivity,
)


class CampaignStore(ABC):
    """Persist and query attack campaigns."""

    @abstractmethod
    def save(self, campaign: AttackCampaign) -> str:
        ...

    @abstractmethod
    def get(self, campaign_id: str) -> Optional[AttackCampaign]:
        ...

    @abstractmethod
    def list_active(self) -> list[AttackCampaign]:
        ...

    @abstractmethod
    def update_status(self, campaign_id: str, status: str) -> Optional[AttackCampaign]:
        ...


class EventStore(ABC):
    """Append-only event / action store (short-term memory)."""

    @abstractmethod
    def append_event(self, event: RawEvent) -> str:
        ...

    @abstractmethod
    def events_for_campaign(self, campaign_id: str, limit: int = 100) -> list[RawEvent]:
        ...

    @abstractmethod
    def record_action(self, action: DefenseAction) -> str:
        ...

    @abstractmethod
    def record_honeypot(self, activity: HoneypotActivity) -> str:
        ...


class MemoryStore(CampaignStore, EventStore):
    """In-memory shared memory. Not persistent across restarts."""

    def __init__(self) -> None:
        self._campaigns: dict[str, AttackCampaign] = {}
        self._events: list[RawEvent] = []
        self._actions: list[DefenseAction] = []
        self._honeypot: list[HoneypotActivity] = []

    # -- CampaignStore --
    def save(self, campaign: AttackCampaign) -> str:
        self._campaigns[campaign.campaign_id] = campaign
        return campaign.campaign_id

    def get(self, campaign_id: str) -> Optional[AttackCampaign]:
        return self._campaigns.get(campaign_id)

    def list_active(self) -> list[AttackCampaign]:
        return [
            c for c in self._campaigns.values()
            if c.status == "active"
        ]

    def update_status(self, campaign_id: str, status: str) -> Optional[AttackCampaign]:
        campaign = self._campaigns.get(campaign_id)
        if campaign is None:
            return None
        campaign.status = status  # type: ignore[assignment]
        return campaign

    # -- EventStore --
    def append_event(self, event: RawEvent) -> str:
        self._events.append(event)
        return event.id

    def events_for_campaign(self, campaign_id: str, limit: int = 100) -> list[RawEvent]:
        return [
            e for e in self._events
            if e.correlation_id == campaign_id
        ][:limit]

    def record_action(self, action: DefenseAction) -> str:
        self._actions.append(action)
        return action.action_id

    def record_honeypot(self, activity: HoneypotActivity) -> str:
        self._honeypot.append(activity)
        return activity.honeypot_session_id

    # -- Inspection helpers (tests / dev) --
    def campaign_count(self) -> int:
        return len(self._campaigns)

    def event_count(self) -> int:
        return len(self._events)

    def clear(self) -> None:
        self._campaigns.clear()
        self._events.clear()
        self._actions.clear()
        self._honeypot.clear()


from .postgres import PostgresStore

__all__ = ["CampaignStore", "EventStore", "MemoryStore", "PostgresStore"]
