"""Identifier and timestamp helpers for KoriSec core objects."""

from __future__ import annotations

from datetime import datetime, timezone
from uuid import uuid4


def new_uuid() -> str:
    """Return a random UUID4 as a lowercase string."""
    return str(uuid4())


def new_correlation_id() -> str:
    """Return a new correlation ID (UUID4) for tracing an incident chain."""
    return new_uuid()


def now_iso() -> str:
    """Return the current UTC time as an ISO-8601 string with a ``Z`` suffix.

    The milliseconds component is preserved; microseconds are truncated to
    three digits to match the examples used throughout the plan.
    """
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.") + f"{datetime.now(timezone.utc).microsecond // 1000:03d}Z"
