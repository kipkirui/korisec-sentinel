"""Deliver campaign and approval alerts to the dashboard, email, Slack, and webhooks."""

from __future__ import annotations

import logging
import threading
from typing import Any, Optional

import httpx

from pkg.alerts.store import get_alert_store
from pkg.alerts.tokens import issue_decision_token
from pkg.auth.jwt_auth import get_user_by_id
from pkg.cloud_mail import app_base_url, send_email

logger = logging.getLogger("korisec.alerts")


def notify_campaign(campaign: dict[str, Any]) -> None:
    tenant_id = campaign.get("tenant_id")
    campaign_id = campaign.get("campaign_id")
    if not tenant_id or not campaign_id:
        return
    title = f"Campaign {campaign.get('severity', 'unknown')} on {(campaign.get('indicators') or {}).get('hostname') or 'protected site'}"
    body = campaign.get("summary") or title
    _dispatch(tenant_id, "campaign", campaign_id, title, body, campaign=campaign)


def notify_pending_action(action: dict[str, Any]) -> None:
    if action.get("status") != "pending":
        return
    tenant_id = action.get("tenant_id")
    action_id = action.get("action_id")
    if not tenant_id or not action_id:
        return
    title = f"Approval needed: {action.get('action_type')}"
    params = action.get("parameters") or {}
    body = f"{action.get('action_type')} for campaign {action.get('campaign_id')} {params}"
    _dispatch(tenant_id, "action", action_id, title, body, action=action)


def _dispatch(
    tenant_id: str,
    kind: str,
    ref_id: str,
    title: str,
    body: str,
    *,
    campaign: Optional[dict[str, Any]] = None,
    action: Optional[dict[str, Any]] = None,
) -> None:
    stored = get_alert_store().record_alert(tenant_id, kind, ref_id, title, body)
    if stored is None:
        return
    threading.Thread(
        target=_deliver,
        args=(tenant_id, title, body, campaign, action),
        daemon=True,
    ).start()


def _deliver(
    tenant_id: str,
    title: str,
    body: str,
    campaign: Optional[dict[str, Any]],
    action: Optional[dict[str, Any]],
) -> None:
    settings = get_alert_store().get_settings(tenant_id)
    links = _decision_links(action) if action else {}
    dashboard = f"{app_base_url()}/dashboard/"
    text = f"{title}\n\n{body}\n\nOpen dashboard: {dashboard}"
    if links:
        text += f"\nApprove: {links['approve']}\nDeny: {links['deny']}"
    if settings.get("email_enabled", True):
        user = get_user_by_id(tenant_id)
        email = (user or {}).get("email")
        if email:
            try:
                send_email(to=email, subject=f"KoriSec: {title}", text_body=text)
            except Exception as exc:
                logger.warning("alert email failed: %s", exc)
    slack = settings.get("slack_webhook")
    if slack:
        try:
            httpx.post(slack, json={"text": text}, timeout=8.0)
        except Exception as exc:
            logger.warning("alert slack failed: %s", exc)
    hook = settings.get("webhook_url")
    if hook:
        try:
            httpx.post(
                hook,
                json={
                    "title": title,
                    "body": body,
                    "campaign": campaign,
                    "action": action,
                    "approve_url": links.get("approve"),
                    "deny_url": links.get("deny"),
                    "dashboard_url": dashboard,
                },
                timeout=8.0,
            )
        except Exception as exc:
            logger.warning("alert webhook failed: %s", exc)


def _decision_links(action: Optional[dict[str, Any]]) -> dict[str, str]:
    if not action or not action.get("action_id"):
        return {}
    base = f"{app_base_url()}/dashboard/decide.html"
    return {
        "approve": f"{base}?token={issue_decision_token(action['action_id'], 'approve')}",
        "deny": f"{base}?token={issue_decision_token(action['action_id'], 'deny')}",
    }
