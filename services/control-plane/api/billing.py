"""Cloud subscription checkout and webhooks (§20)."""

from __future__ import annotations

import json
import logging

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, Field

from api.auth_deps import require_dashboard_user
from pkg.auth.jwt_auth import (
    find_user_id_by_billing_customer,
    find_user_id_by_email,
    get_billing_record,
    update_billing_record,
)
from pkg.billing.catalog import ANNUAL_DISCOUNT_PCT, PLAN_CATALOG, plan_display
from pkg.billing.events import record_billing_event
from pkg.billing.paystack_client import (
    PAYSTACK_PUBLIC_KEY,
    create_or_fetch_customer,
    disable_subscription,
    initialize_subscription,
    normalize_interval,
    payment_configured,
    payment_mode,
    plan_code,
    plan_id_from_code,
    verify_transaction,
    verify_webhook_signature,
)

logger = logging.getLogger("korisec.api.billing")

router = APIRouter(prefix="/billing", tags=["billing"])

VALID_PAID_PLANS = frozenset({"cloud", "managed"})


class CheckoutIn(BaseModel):
    plan: str = Field(pattern="^(cloud|managed)$")
    interval: str = Field(default="monthly", pattern="^(monthly|annually|annual|yearly)$")


def _status_payload(row: dict) -> dict:
    plans = []
    for item in PLAN_CATALOG:
        monthly_ok = bool(plan_code(item["id"], "monthly"))
        annual_ok = bool(plan_code(item["id"], "annually"))
        plans.append(
            {
                **{k: v for k, v in item.items() if k != "bullets"},
                "bullets": item["bullets"],
                "available_monthly": monthly_ok,
                "available_annually": annual_ok,
                "available": monthly_ok,
                "current": row["plan"] == item["id"],
            }
        )
    monthly_ready = all(plan_code(name, "monthly") for name in VALID_PAID_PLANS)
    annual_ready = all(plan_code(name, "annually") for name in VALID_PAID_PLANS)
    configured = payment_configured()
    return {
        "checkout_available": configured and monthly_ready,
        "annual_available": configured and annual_ready,
        "payment_mode": payment_mode() if configured else None,
        "plan": row["plan"],
        "plan_label": plan_display(row["plan"]),
        "trial_ends_at": row.get("trial_ends_at"),
        "has_subscription": bool(row.get("billing_subscription_code")),
        "annual_discount_pct": ANNUAL_DISCOUNT_PCT,
        "plans": plans,
        "setup_hint": (
            None
            if configured and monthly_ready and annual_ready
            else "Subscription checkout is not fully configured on this control plane."
        ),
    }


@router.get("/status")
async def billing_status(user: dict = Depends(require_dashboard_user)):
    row = get_billing_record(user["id"])
    if row is None:
        raise HTTPException(status_code=404, detail="account not found")
    return _status_payload(row)


@router.post("/checkout")
async def checkout(payload: CheckoutIn, user: dict = Depends(require_dashboard_user)):
    if not payment_configured():
        raise HTTPException(status_code=503, detail="Subscription checkout is not available")
    cycle = normalize_interval(payload.interval)
    if not plan_code(payload.plan, cycle):
        label = "annual" if cycle == "annually" else "monthly"
        raise HTTPException(
            status_code=503,
            detail=f"{label} billing for '{payload.plan}' is not configured",
        )

    row = get_billing_record(user["id"])
    if row is None:
        raise HTTPException(status_code=404, detail="account not found")

    customer_code = row.get("billing_customer_code")
    if not customer_code:
        try:
            customer_code = create_or_fetch_customer(email=row["email"])
        except Exception as exc:
            logger.exception("billing customer create failed")
            raise HTTPException(status_code=502, detail=str(exc)) from exc
        update_billing_record(user["id"], billing_customer_code=customer_code)

    try:
        data = initialize_subscription(
            email=row["email"],
            plan=payload.plan,
            customer_code=customer_code,
            interval=cycle,
        )
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    record_billing_event(
        event_type="checkout.started",
        user_id=user["id"],
        plan=payload.plan,
        payload={"interval": cycle},
    )
    return {
        "status": "ok",
        "authorization_url": data.get("authorization_url"),
        "reference": data.get("reference"),
        "interval": cycle,
        "callback_note": "After paying, return to Billing and refresh your plan.",
        "inline_public_key": PAYSTACK_PUBLIC_KEY or None,
    }


@router.post("/cancel")
async def cancel_subscription(user: dict = Depends(require_dashboard_user)):
    if not payment_configured():
        raise HTTPException(status_code=503, detail="Subscription checkout is not available")

    row = get_billing_record(user["id"])
    if row is None:
        raise HTTPException(status_code=404, detail="account not found")
    sub = row.get("billing_subscription_code")
    if not sub:
        raise HTTPException(status_code=400, detail="No active subscription")

    try:
        disable_subscription(sub)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    update_billing_record(
        user["id"],
        plan="trial",
        billing_subscription_code=None,
    )
    record_billing_event(event_type="subscription.cancelled", user_id=user["id"])
    return {
        "status": "ok",
        "plan": "trial",
        "message": "Subscription cancelled. Features follow your trial or policy limits.",
    }


def _plan_from_verify_data(data: dict) -> str | None:
    metadata = data.get("metadata") or {}
    plan_obj = data.get("plan") or {}
    plan = None
    if isinstance(plan_obj, dict):
        plan = plan_id_from_code(plan_obj.get("plan_code") or plan_obj.get("id"))
        if not plan and plan_obj.get("name"):
            name = str(plan_obj["name"]).strip().lower()
            for candidate in VALID_PAID_PLANS:
                if candidate in name:
                    plan = candidate
                    break
    if not plan and isinstance(metadata, dict):
        maybe = str(metadata.get("plan", "")).strip().lower()
        if maybe in VALID_PAID_PLANS:
            plan = maybe
    if not plan:
        paid_plan_code = None
        if isinstance(plan_obj, dict):
            paid_plan_code = plan_obj.get("plan_code") or plan_obj.get("id")
        plan = plan_id_from_code(str(paid_plan_code) if paid_plan_code else None)
    return plan


@router.get("/verify")
async def verify_payment(reference: str, user: dict = Depends(require_dashboard_user)):
    if not payment_configured():
        raise HTTPException(status_code=503, detail="Subscription checkout is not available")
    try:
        data = verify_transaction(reference)
    except Exception as exc:
        raise HTTPException(status_code=502, detail=str(exc)) from exc

    if data.get("status") != "success":
        raise HTTPException(status_code=400, detail="Payment not successful")

    plan = _plan_from_verify_data(data)
    customer = data.get("customer") or {}
    customer_code = customer.get("customer_code")
    subscription_code = None
    if isinstance(data.get("subscription"), dict):
        subscription_code = data["subscription"].get("subscription_code")

    row = get_billing_record(user["id"])
    if row is None:
        raise HTTPException(status_code=404, detail="account not found")

    updates: dict = {}
    if plan:
        updates["plan"] = plan
    if customer_code and not row.get("billing_customer_code"):
        updates["billing_customer_code"] = customer_code
    if subscription_code:
        updates["billing_subscription_code"] = subscription_code
    if updates:
        row = update_billing_record(user["id"], **updates) or row

    record_billing_event(
        event_type="payment.verify",
        user_id=user["id"],
        payment_reference=reference,
        amount=data.get("amount"),
        currency=data.get("currency"),
        plan=row.get("plan") if plan else None,
        payload={"status": data.get("status"), "plan_detected": plan},
    )

    return {
        "status": "ok",
        "plan": row["plan"],
        "plan_label": plan_display(row["plan"]),
        "reference": reference,
        "amount": data.get("amount"),
        "currency": data.get("currency"),
    }


@router.post("/webhook")
async def billing_webhook(request: Request):
    body = await request.body()
    signature = request.headers.get("x-paystack-signature")
    if not verify_webhook_signature(body, signature):
        raise HTTPException(status_code=400, detail="Invalid signature")

    try:
        event = json.loads(body.decode("utf-8"))
    except json.JSONDecodeError as exc:
        raise HTTPException(status_code=400, detail="Invalid JSON") from exc

    event_type = event.get("event")
    data = event.get("data") or {}
    logger.info("billing webhook event=%s", event_type)

    customer = data.get("customer") or {}
    customer_code = customer.get("customer_code")
    email = (customer.get("email") or data.get("customer_email") or "").strip().lower()
    subscription_code = data.get("subscription_code") or (
        (data.get("subscription") or {}).get("subscription_code")
    )

    plan = None
    plan_obj = data.get("plan") or {}
    if isinstance(plan_obj, dict):
        plan = plan_id_from_code(plan_obj.get("plan_code"))
        if not plan and plan_obj.get("name"):
            name = str(plan_obj["name"]).strip().lower()
            for candidate in VALID_PAID_PLANS:
                if candidate in name:
                    plan = candidate
                    break

    user_id = None
    if customer_code:
        user_id = find_user_id_by_billing_customer(customer_code)
    if not user_id and email:
        user_id = find_user_id_by_email(email)
    if not user_id:
        logger.warning("billing webhook user not found event=%s email=%s", event_type, email)
        return {"status": "ignored"}

    if event_type in {"subscription.create", "charge.success"} and plan:
        update_billing_record(
            user_id,
            plan=plan,
            billing_customer_code=customer_code,
            billing_subscription_code=subscription_code,
        )
    elif event_type in {"subscription.not_renew", "subscription.disable"}:
        update_billing_record(user_id, plan="trial", billing_subscription_code=None)

    record_billing_event(
        event_type=f"webhook.{event_type}",
        user_id=user_id,
        payment_reference=data.get("reference"),
        amount=data.get("amount"),
        currency=data.get("currency"),
        plan=plan,
        payload={"event": event_type, "email": email},
    )
    return {"status": "ok"}