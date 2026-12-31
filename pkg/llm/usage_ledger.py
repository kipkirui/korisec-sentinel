"""Per-tenant hosted LLM usage and abuse guards (Phase 0 in-memory)."""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Any

# Defaults — override per environment / plan in Phase 1 Postgres.
DEFAULT_MONTHLY_TOKEN_LIMIT = int(os.getenv("KORISEC_HOSTED_MONTHLY_TOKEN_LIMIT", "3000000"))
DEFAULT_DAILY_REQUEST_LIMIT = int(os.getenv("KORISEC_HOSTED_DAILY_REQUEST_LIMIT", "5000"))
DEFAULT_RPM_LIMIT = int(os.getenv("KORISEC_HOSTED_RPM_LIMIT", "60"))
MAX_SINGLE_REQUEST_TOKENS = int(os.getenv("KORISEC_HOSTED_MAX_REQUEST_TOKENS", "100000"))


def _period_key(ts: float | None = None) -> str:
    t = time.gmtime(ts or time.time())
    return f"{t.tm_year:04d}-{t.tm_mon:02d}"


def _day_key(ts: float | None = None) -> str:
    t = time.gmtime(ts or time.time())
    return f"{t.tm_year:04d}-{t.tm_mon:02d}-{t.tm_mday:02d}"


@dataclass
class TenantUsage:
    tenant_id: str
    month: str = ""
    day: str = ""
    tokens_in: int = 0
    tokens_out: int = 0
    requests_month: int = 0
    requests_day: int = 0
    rpm_minute: int = 0
    rpm_count: int = 0
    blocked: bool = False
    block_reason: str = ""
    abuse_flags: list[str] = field(default_factory=list)


_ledgers: dict[str, TenantUsage] = {}


def _ledger(tenant_id: str) -> TenantUsage:
    now = time.time()
    month = _period_key(now)
    day = _day_key(now)
    row = _ledgers.get(tenant_id)
    if row is None or row.month != month:
        row = TenantUsage(tenant_id=tenant_id, month=month, day=day)
        _ledgers[tenant_id] = row
    elif row.day != day:
        row.day = day
        row.requests_day = 0
    return row


def monthly_token_limit() -> int:
    return DEFAULT_MONTHLY_TOKEN_LIMIT


def check_request_allowed(
    tenant_id: str,
    *,
    estimated_tokens: int = 0,
) -> None:
    """Raise ValueError when hosted usage should be refused."""
    row = _ledger(tenant_id)
    if row.blocked:
        raise ValueError(row.block_reason or "Hosted model access is suspended")

    if estimated_tokens > MAX_SINGLE_REQUEST_TOKENS:
        row.abuse_flags.append("oversized_request")
        raise ValueError("Single request exceeds hosted token limit")

    total = row.tokens_in + row.tokens_out + estimated_tokens
    if total > monthly_token_limit():
        row.blocked = True
        row.block_reason = "Monthly hosted token budget exceeded"
        row.abuse_flags.append("monthly_cap")
        raise ValueError(row.block_reason)

    if row.requests_day >= DEFAULT_DAILY_REQUEST_LIMIT:
        row.abuse_flags.append("daily_request_cap")
        raise ValueError("Daily hosted request limit reached — try again tomorrow or bring your own keys")

    now_min = int(time.time() // 60)
    if row.rpm_minute != now_min:
        row.rpm_minute = now_min
        row.rpm_count = 0
    if row.rpm_count >= DEFAULT_RPM_LIMIT:
        row.abuse_flags.append("rpm_burst")
        raise ValueError("Too many hosted requests — slow down or use your own provider keys")
    row.rpm_count += 1


def record_usage(
    tenant_id: str,
    *,
    tokens_in: int = 0,
    tokens_out: int = 0,
    model: str | None = None,
    meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    row = _ledger(tenant_id)
    row.tokens_in += max(0, int(tokens_in))
    row.tokens_out += max(0, int(tokens_out))
    row.requests_month += 1
    row.requests_day += 1

    total = row.tokens_in + row.tokens_out
    if total > monthly_token_limit():
        row.blocked = True
        row.block_reason = "Monthly hosted token budget exceeded"

    return usage_summary(tenant_id)


def usage_summary(tenant_id: str) -> dict[str, Any]:
    row = _ledger(tenant_id)
    used = row.tokens_in + row.tokens_out
    limit = monthly_token_limit()
    return {
        "tenant_id": tenant_id,
        "period": row.month,
        "tokens_in": row.tokens_in,
        "tokens_out": row.tokens_out,
        "tokens_total": used,
        "token_limit": limit,
        "tokens_remaining": max(0, limit - used),
        "requests_month": row.requests_month,
        "requests_day": row.requests_day,
        "daily_request_limit": DEFAULT_DAILY_REQUEST_LIMIT,
        "rpm_limit": DEFAULT_RPM_LIMIT,
        "blocked": row.blocked,
        "block_reason": row.block_reason or None,
        "abuse_flags": list(row.abuse_flags[-20:]),
    }


def admin_set_blocked(tenant_id: str, *, blocked: bool, reason: str = "") -> dict[str, Any]:
    row = _ledger(tenant_id)
    row.blocked = blocked
    row.block_reason = reason if blocked else ""
    return usage_summary(tenant_id)