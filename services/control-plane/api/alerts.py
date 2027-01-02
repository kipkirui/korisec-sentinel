"""Tenant alert settings and inbox."""

from __future__ import annotations

from typing import Optional
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from api.auth_deps import require_dashboard_user
from pkg.alerts.store import get_alert_store

router = APIRouter()


class AlertSettings(BaseModel):
    email_enabled: Optional[bool] = None
    slack_webhook: Optional[str] = None
    webhook_url: Optional[str] = None


def _tenant(user: dict) -> str:
    return str(user.get("tenant_id") or user["id"])


def _https_url(value: Optional[str], *, slack: bool = False) -> Optional[str]:
    if value is None:
        return None
    url = value.strip()
    if url == "":
        return ""
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.netloc:
        raise HTTPException(status_code=400, detail="webhook URLs must be https")
    if slack and parsed.netloc != "hooks.slack.com":
        raise HTTPException(status_code=400, detail="Slack webhook must be hooks.slack.com")
    return url


@router.get("/settings")
async def get_settings(user: dict = Depends(require_dashboard_user)):
    return get_alert_store().public_settings(_tenant(user))


@router.put("/settings")
async def put_settings(body: AlertSettings, user: dict = Depends(require_dashboard_user)):
    return get_alert_store().save_settings(
        _tenant(user),
        email_enabled=body.email_enabled,
        slack_webhook=_https_url(body.slack_webhook, slack=True),
        webhook_url=_https_url(body.webhook_url),
    )


@router.get("")
async def list_alerts(user: dict = Depends(require_dashboard_user)):
    items = get_alert_store().list_alerts(_tenant(user))
    unread = sum(1 for item in items if not item.get("read"))
    return {"alerts": items, "count": len(items), "unread": unread}


@router.post("/read")
async def mark_read(user: dict = Depends(require_dashboard_user)):
    get_alert_store().mark_read(_tenant(user))
    return {"ok": True}
