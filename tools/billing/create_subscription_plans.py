#!/usr/bin/env python3
"""Create KoriSec Cloud subscription plans and print plan_code env vars.

Usage:
  python tools/billing/create_subscription_plans.py --interval both
  python tools/billing/create_subscription_plans.py --interval annually --currency USD

Requires PAYSTACK_SECRET_KEY in the environment.
"""

from __future__ import annotations

import argparse
import json
import os
import sys

import httpx

ANNUAL_DISCOUNT = 0.80

PLANS = [
    {
        "monthly_base": "PAYSTACK_PLAN_CLOUD",
        "annual_base": "PAYSTACK_PLAN_CLOUD_ANNUAL",
        "name": "KoriSec Cloud",
        "usd": 49,
        "description": "Managed SOC control plane — bring your own model keys",
    },
    {
        "monthly_base": "PAYSTACK_PLAN_MANAGED",
        "annual_base": "PAYSTACK_PLAN_MANAGED_ANNUAL",
        "name": "KoriSec Cloud + AI",
        "usd": 99,
        "description": "Managed SOC with included model routing",
    },
]


def mode_from_secret(secret: str) -> str:
    return "live" if secret.startswith("sk_live") else "test"


def mode_key(base: str, mode: str) -> str:
    return f"{base}_{'LIVE' if mode == 'live' else 'TEST'}"


def amount_for(plan: dict, currency: str, *, annually: bool) -> int:
    currency = currency.upper()
    if currency != "USD":
        raise SystemExit("Only USD amounts are defined in this script; extend amount_for for other currencies.")
    base = plan["usd"] * 100
    if annually:
        return int(round(base * 12 * ANNUAL_DISCOUNT))
    return int(base)


def create_plan(*, secret: str, name: str, interval: str, amount: int, currency: str, description: str) -> str:
    body = {
        "name": name,
        "interval": interval,
        "amount": amount,
        "currency": currency,
        "description": description,
    }
    with httpx.Client(timeout=30.0) as client:
        resp = client.post(
            "https://api.paystack.co/plan",
            headers={"Authorization": f"Bearer {secret}", "Content-Type": "application/json"},
            json=body,
        )
        data = resp.json()
        if resp.status_code >= 400 or not data.get("status"):
            raise RuntimeError(data.get("message") or resp.text)
        return data["data"]["plan_code"]


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--interval", choices=("monthly", "annually", "both"), default="both")
    parser.add_argument("--currency", default=os.environ.get("PAYSTACK_CURRENCY", "USD"))
    args = parser.parse_args()

    secret = os.environ.get("PAYSTACK_SECRET_KEY", "").strip()
    if not secret:
        print("PAYSTACK_SECRET_KEY is not set", file=sys.stderr)
        return 1

    mode = mode_from_secret(secret)
    intervals = ["monthly", "annually"] if args.interval == "both" else [args.interval]

    print(f"# Mode: {mode} — paste into .env\n")
    for plan in PLANS:
        for interval in intervals:
            annually = interval == "annually"
            amount = amount_for(plan, args.currency, annually=annually)
            suffix = " Annual" if annually else ""
            code = create_plan(
                secret=secret,
                name=f"{plan['name']}{suffix}",
                interval=interval,
                amount=amount,
                currency=args.currency.upper(),
                description=plan["description"],
            )
            base = plan["annual_base"] if annually else plan["monthly_base"]
            print(f"{mode_key(base, mode)}={code}")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())