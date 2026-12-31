"""In-memory billing event log (Phase 0 — replace with Postgres in Phase 1)."""

from __future__ import annotations

import logging
import time
from typing import Any

logger = logging.getLogger("korisec.billing.events")

_events: list[dict[str, Any]] = []
_MAX = 500


def record_billing_event(
    *,
    event_type: str,
    user_id: str | None = None,
    payment_reference: str | None = None,
    amount: int | None = None,
    currency: str | None = None,
    plan: str | None = None,
    payload: dict[str, Any] | None = None,
) -> None:
    row = {
        "event_type": event_type[:64],
        "user_id": user_id,
        "payment_reference": (payment_reference or "")[:128] or None,
        "amount": amount,
        "currency": (currency or "")[:8] or None,
        "plan": (plan or "")[:32] or None,
        "payload": payload or {},
        "created_at": time.time(),
    }
    _events.append(row)
    if len(_events) > _MAX:
        del _events[: len(_events) - _MAX]


def list_recent_events(limit: int = 50) -> list[dict[str, Any]]:
    return list(reversed(_events[-limit:]))