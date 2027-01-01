"""KoriSec Cloud plan catalog (SOC product — not legacy website scanner tiers)."""

from __future__ import annotations

ANNUAL_DISCOUNT_PCT = 20

VALID_PLAN_IDS = frozenset({"trial", "cloud", "managed"})


def _annual_usd(monthly: int) -> int:
    return int(round(monthly * 12 * (100 - ANNUAL_DISCOUNT_PCT) / 100))


PLAN_CATALOG = [
    {
        "id": "cloud",
        "name": "Cloud",
        "price_usd": 49,
        "price_usd_annual": _annual_usd(49),
        "price_kes": 6420,
        "price_kes_annual": 61632,
        "annual_discount_pct": ANNUAL_DISCOUNT_PCT,
        "tagline": "Managed swarm — bring your own model keys",
        "hosted_models": False,
        "bullets": [
            "Hosted control plane & dashboard",
            "You connect OpenAI, Anthropic, OpenRouter, or local models",
            "Full agent swarm & policy gates",
            "Slack, email, and webhook integrations",
        ],
    },
    {
        "id": "managed",
        "name": "Cloud + AI",
        "price_usd": 99,
        "price_usd_annual": _annual_usd(99),
        "price_kes": 12970,
        "price_kes_annual": 124512,
        "annual_discount_pct": ANNUAL_DISCOUNT_PCT,
        "tagline": "Same platform — model access included",
        "hosted_models": True,
        "bullets": [
            "Everything in Cloud",
            "Included model routing — no API keys required to start",
            "Fair-use caps with upgrade path (Phase 1 metering)",
            "Priority routing for security-analysis workloads",
        ],
    },
]


def plan_display(plan_id: str) -> str:
    for item in PLAN_CATALOG:
        if item["id"] == plan_id:
            return item["name"]
    if plan_id == "trial":
        return "Trial"
    return plan_id


def plan_includes_hosted_models(plan_id: str) -> bool:
    if plan_id == "managed":
        return True
    return False