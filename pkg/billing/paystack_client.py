"""Subscription payment provider API client (server-side only)."""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
from typing import Any

import httpx

logger = logging.getLogger("korisec.billing.paystack")

PAYSTACK_SECRET_KEY = os.environ.get("PAYSTACK_SECRET_KEY", "").strip()
PAYSTACK_PUBLIC_KEY = os.environ.get("PAYSTACK_PUBLIC_KEY", "").strip()
PAYSTACK_WEBHOOK_SECRET = os.environ.get("PAYSTACK_WEBHOOK_SECRET", "").strip() or PAYSTACK_SECRET_KEY
PAYSTACK_CALLBACK_URL = os.environ.get(
    "PAYSTACK_CALLBACK_URL", "http://127.0.0.1:9091/dashboard/billing-callback.html"
).strip()

PLAN_ENV_KEYS = {
    "cloud": {
        "monthly": "PAYSTACK_PLAN_CLOUD",
        "annually": "PAYSTACK_PLAN_CLOUD_ANNUAL",
    },
    "managed": {
        "monthly": "PAYSTACK_PLAN_MANAGED",
        "annually": "PAYSTACK_PLAN_MANAGED_ANNUAL",
    },
}

BASE = "https://api.paystack.co"


def payment_configured() -> bool:
    return bool(os.environ.get("PAYSTACK_SECRET_KEY", "").strip())


def payment_mode() -> str:
    secret = os.environ.get("PAYSTACK_SECRET_KEY", "").strip()
    if secret.startswith("sk_live"):
        return "live"
    return "test"


def _env_plan(base_key: str, mode: str | None = None) -> str:
    mode = mode or payment_mode()
    suffix = "LIVE" if mode == "live" else "TEST"
    for key in (f"{base_key}_{suffix}", base_key):
        value = os.environ.get(key, "").strip()
        if value:
            return value
    return ""


def _plan_codes(mode: str | None = None) -> dict[str, dict[str, str]]:
    return {
        plan: {interval: _env_plan(env_key, mode) for interval, env_key in intervals.items()}
        for plan, intervals in PLAN_ENV_KEYS.items()
    }


def normalize_interval(interval: str | None) -> str:
    value = str(interval or "monthly").strip().lower()
    if value in {"annual", "annually", "yearly", "year"}:
        return "annually"
    return "monthly"


def plan_code(plan: str, interval: str | None = "monthly") -> str | None:
    bucket = _plan_codes().get(plan) or {}
    code = bucket.get(normalize_interval(interval)) or ""
    return code or None


def plan_id_from_code(paid_code: str | None) -> str | None:
    if not paid_code:
        return None
    needle = str(paid_code)
    for mode in ("test", "live"):
        for name, intervals in _plan_codes(mode).items():
            for code in intervals.values():
                if code and code == needle:
                    return name
    return None


def _headers() -> dict[str, str]:
    secret = os.environ.get("PAYSTACK_SECRET_KEY", "").strip()
    return {
        "Authorization": f"Bearer {secret}",
        "Content-Type": "application/json",
    }


def _request(method: str, path: str, json: dict | None = None) -> dict[str, Any]:
    secret = os.environ.get("PAYSTACK_SECRET_KEY", "").strip()
    if not secret:
        raise RuntimeError("billing secret key is not configured")
    with httpx.Client(timeout=30.0) as client:
        resp = client.request(method, f"{BASE}{path}", headers=_headers(), json=json)
        data = resp.json()
        if resp.status_code >= 400 or not data.get("status"):
            message = data.get("message") if isinstance(data, dict) else resp.text
            logger.warning("billing provider error %s %s: %s", method, path, message)
            raise RuntimeError(message or f"billing provider error ({resp.status_code})")
        return data


def create_or_fetch_customer(*, email: str, first_name: str | None = None) -> str:
    payload: dict[str, Any] = {"email": email}
    if first_name:
        payload["first_name"] = first_name
    try:
        data = _request("POST", "/customer", json=payload)
        return data["data"]["customer_code"]
    except RuntimeError:
        data = _request("GET", f"/customer/{email}")
        return data["data"]["customer_code"]


def initialize_subscription(
    *,
    email: str,
    plan: str,
    customer_code: str | None = None,
    interval: str | None = "monthly",
) -> dict:
    cycle = normalize_interval(interval)
    code = plan_code(plan, cycle)
    if not code:
        label = "annual" if cycle == "annually" else "monthly"
        raise RuntimeError(f"{label} plan code not configured for '{plan}'")

    plan_data = _request("GET", f"/plan/{code}")["data"]
    amount = plan_data.get("amount")
    currency = plan_data.get("currency") or os.environ.get("PAYSTACK_CURRENCY", "USD")
    if not amount:
        raise RuntimeError(f"plan '{plan}' ({cycle}) has no amount configured")

    payload: dict[str, Any] = {
        "email": email,
        "plan": code,
        "amount": int(amount),
        "currency": currency,
        "callback_url": PAYSTACK_CALLBACK_URL,
        "metadata": {
            "plan": plan,
            "interval": cycle,
            "custom_fields": [
                {"display_name": "KoriSec plan", "variable_name": "korisec_plan", "value": plan},
                {
                    "display_name": "Billing interval",
                    "variable_name": "korisec_interval",
                    "value": cycle,
                },
            ],
        },
    }
    if customer_code:
        payload["customer"] = customer_code

    data = _request("POST", "/transaction/initialize", json=payload)
    return data["data"]


def disable_subscription(subscription_code: str) -> dict:
    sub = _request("GET", f"/subscription/{subscription_code}")["data"]
    email_token = sub.get("email_token")
    if not email_token:
        raise RuntimeError("Missing subscription email_token")
    return _request(
        "POST",
        "/subscription/disable",
        json={"code": subscription_code, "token": email_token},
    )["data"]


def verify_transaction(reference: str) -> dict:
    return _request("GET", f"/transaction/verify/{reference}")["data"]


def verify_webhook_signature(body: bytes, signature: str | None) -> bool:
    if not signature or not PAYSTACK_WEBHOOK_SECRET:
        return False
    digest = hmac.new(
        PAYSTACK_WEBHOOK_SECRET.encode("utf-8"),
        body,
        hashlib.sha512,
    ).hexdigest()
    return hmac.compare_digest(digest, signature)