"""Per-tenant hosted LLM quotas with auditable events."""

from __future__ import annotations

import os
from typing import Any, Optional

from pkg.llm.usage_store import UsageEvent, UsageStore, usage_store_from_env

DEFAULT_MONTHLY_TOKEN_LIMIT = int(os.getenv("KORISEC_HOSTED_MONTHLY_TOKEN_LIMIT", "3000000"))
DEFAULT_DAILY_REQUEST_LIMIT = int(os.getenv("KORISEC_HOSTED_DAILY_REQUEST_LIMIT", "5000"))
DEFAULT_RPM_LIMIT = int(os.getenv("KORISEC_HOSTED_RPM_LIMIT", "60"))
MAX_SINGLE_REQUEST_TOKENS = int(os.getenv("KORISEC_HOSTED_MAX_REQUEST_TOKENS", "100000"))

_store: Optional[UsageStore] = None


def bind_usage_store(store: UsageStore) -> None:
    global _store
    _store = store


def get_usage_store() -> UsageStore:
    global _store
    if _store is None:
        _store = usage_store_from_env()
    return _store


def monthly_token_limit() -> int:
    return DEFAULT_MONTHLY_TOKEN_LIMIT


def _reason_code(message: str) -> str:
    m = message.lower()
    if "monthly" in m:
        return "monthly_cap"
    if "daily" in m:
        return "daily_request_cap"
    if "slow down" in m or "many hosted" in m:
        return "rpm_burst"
    if "single request" in m:
        return "oversized_request"
    if "suspended" in m or "blocked" in m:
        return "blocked"
    return "denied"


def record_denied(
    tenant_id: str,
    *,
    message: str,
    service: str = "unknown",
    estimated_tokens: int = 0,
    action_id: str | None = None,
    campaign_id: str | None = None,
    correlation_id: str | None = None,
    model: str | None = None,
) -> dict[str, Any]:
    store = get_usage_store()
    code = _reason_code(message)
    return store.append_event(
        UsageEvent(
            tenant_id=tenant_id,
            tokens_in=estimated_tokens,
            tokens_out=0,
            service=service,
            action_id=action_id,
            campaign_id=campaign_id,
            correlation_id=correlation_id,
            model=model,
            event_type="denied",
            deny_reason=message,
            reason_code=code,
        )
    )


def denial_context(tenant_id: str, *, reason_code: str | None = None) -> dict[str, Any]:
    store = get_usage_store()
    summary = usage_summary(tenant_id)
    recent = store.list_events(
        tenant_id,
        event_type="denied",
        limit=5,
        offset=0,
    )
    top = store.top_consumers(tenant_id, month=summary.get("period"), limit=5)
    return {
        "summary": summary,
        "reason_code": reason_code,
        "recent_denials": recent.get("events", []),
        "top_consumers": top,
        "help": "Review usage audit for which actions consumed tokens. Upgrade, add your own keys, or contact support.",
    }


def check_request_allowed(
    tenant_id: str,
    *,
    estimated_tokens: int = 0,
    service: str = "unknown",
    action_id: str | None = None,
    campaign_id: str | None = None,
    correlation_id: str | None = None,
    model: str | None = None,
) -> None:
    store = get_usage_store()
    row = store.get_state(tenant_id)
    if row.blocked:
        msg = row.block_reason or "Hosted model access is suspended"
        record_denied(
            tenant_id,
            message=msg,
            service=service,
            estimated_tokens=estimated_tokens,
            action_id=action_id,
            campaign_id=campaign_id,
            correlation_id=correlation_id,
            model=model,
        )
        raise ValueError(msg)

    if estimated_tokens > MAX_SINGLE_REQUEST_TOKENS:
        msg = "Single request exceeds hosted token limit"
        row.abuse_flags.append("oversized_request")
        store.save_state(row)
        record_denied(
            tenant_id,
            message=msg,
            service=service,
            estimated_tokens=estimated_tokens,
            action_id=action_id,
            campaign_id=campaign_id,
            correlation_id=correlation_id,
            model=model,
        )
        raise ValueError(msg)

    total = row.tokens_in + row.tokens_out + estimated_tokens
    if total > monthly_token_limit():
        row.blocked = True
        row.block_reason = "Monthly hosted token budget exceeded"
        row.abuse_flags.append("monthly_cap")
        store.save_state(row)
        record_denied(
            tenant_id,
            message=row.block_reason,
            service=service,
            estimated_tokens=estimated_tokens,
            action_id=action_id,
            campaign_id=campaign_id,
            correlation_id=correlation_id,
            model=model,
        )
        raise ValueError(row.block_reason)

    if row.requests_day >= DEFAULT_DAILY_REQUEST_LIMIT:
        row.abuse_flags.append("daily_request_cap")
        store.save_state(row)
        msg = "Daily hosted request limit reached — try again tomorrow or bring your own keys"
        record_denied(
            tenant_id,
            message=msg,
            service=service,
            estimated_tokens=estimated_tokens,
            action_id=action_id,
            campaign_id=campaign_id,
            correlation_id=correlation_id,
            model=model,
        )
        raise ValueError(msg)

    import time

    now_min = int(time.time() // 60)
    if row.rpm_minute != now_min:
        row.rpm_minute = now_min
        row.rpm_count = 0
    if row.rpm_count >= DEFAULT_RPM_LIMIT:
        row.abuse_flags.append("rpm_burst")
        store.save_state(row)
        msg = "Too many hosted requests — slow down or use your own provider keys"
        record_denied(
            tenant_id,
            message=msg,
            service=service,
            estimated_tokens=estimated_tokens,
            action_id=action_id,
            campaign_id=campaign_id,
            correlation_id=correlation_id,
            model=model,
        )
        raise ValueError(msg)
    row.rpm_count += 1
    store.save_state(row)


def record_usage(
    tenant_id: str,
    *,
    tokens_in: int = 0,
    tokens_out: int = 0,
    model: str | None = None,
    provider: str | None = None,
    service: str = "unknown",
    action_id: str | None = None,
    campaign_id: str | None = None,
    correlation_id: str | None = None,
    meta: dict[str, Any] | None = None,
    apply_hosted_limits: bool = True,
) -> dict[str, Any]:
    store = get_usage_store()
    row = store.get_state(tenant_id)
    row.tokens_in += max(0, int(tokens_in))
    row.tokens_out += max(0, int(tokens_out))
    row.requests_month += 1
    row.requests_day += 1

    total = row.tokens_in + row.tokens_out
    if apply_hosted_limits and total > monthly_token_limit():
        row.blocked = True
        row.block_reason = "Monthly hosted token budget exceeded"

    store.save_state(row)
    store.append_event(
        UsageEvent(
            tenant_id=tenant_id,
            tokens_in=tokens_in,
            tokens_out=tokens_out,
            service=service,
            action_id=action_id,
            campaign_id=campaign_id,
            correlation_id=correlation_id,
            model=model,
            provider=provider or "korisec_hosted",
            event_type="inference",
            meta=meta or {},
        )
    )
    return usage_summary(tenant_id, hosted=apply_hosted_limits)


def usage_summary(tenant_id: str, *, hosted: bool = True) -> dict[str, Any]:
    store = get_usage_store()
    row = store.get_state(tenant_id)
    used = row.tokens_in + row.tokens_out
    limit = monthly_token_limit() if hosted else None
    return {
        "tenant_id": tenant_id,
        "period": row.month,
        "mode": "hosted" if hosted else "byok",
        "tokens_in": row.tokens_in,
        "tokens_out": row.tokens_out,
        "tokens_total": used,
        "token_limit": limit,
        "tokens_remaining": max(0, limit - used) if limit is not None else None,
        "requests_month": row.requests_month,
        "requests_day": row.requests_day,
        "daily_request_limit": DEFAULT_DAILY_REQUEST_LIMIT if hosted else None,
        "rpm_limit": DEFAULT_RPM_LIMIT if hosted else None,
        "blocked": bool(row.blocked) if hosted else False,
        "block_reason": (row.block_reason or None) if hosted else None,
        "abuse_flags": list(row.abuse_flags[-20:]) if hosted else [],
        "fair_use": hosted,
    }


def list_usage_events(tenant_id: str, **filters) -> dict[str, Any]:
    return get_usage_store().list_events(tenant_id, **filters)


def admin_set_blocked(tenant_id: str, *, blocked: bool, reason: str = "") -> dict[str, Any]:
    store = get_usage_store()
    row = store.get_state(tenant_id)
    row.blocked = blocked
    row.block_reason = reason if blocked else ""
    store.save_state(row)
    if blocked:
        record_denied(tenant_id, message=reason or "Administratively blocked", service="platform")
    return usage_summary(tenant_id)