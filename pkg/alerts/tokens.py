"""Signed one-time Approve/Deny tokens for Slack, email, and webhook links."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from pkg.auth.jwt_auth import JWT_SECRET
from pkg.alerts.store import get_alert_store

TTL_HOURS = 24


def _sign(payload: str) -> str:
    return hmac.new(JWT_SECRET.encode(), payload.encode(), hashlib.sha256).hexdigest()


def issue_decision_token(action_id: str, decision: str) -> str:
    nonce = secrets.token_urlsafe(16)
    expires = datetime.now(timezone.utc) + timedelta(hours=TTL_HOURS)
    expires_at = expires.strftime("%Y-%m-%dT%H:%M:%SZ")
    body = {"a": action_id, "d": decision, "e": expires_at, "n": nonce}
    raw = base64.urlsafe_b64encode(json.dumps(body, separators=(",", ":")).encode()).decode().rstrip("=")
    get_alert_store().store_token(nonce, action_id, decision, expires_at)
    return f"{raw}.{_sign(raw)}"


def read_decision_token(token: str) -> dict[str, Any]:
    try:
        raw, sig = token.split(".", 1)
    except ValueError as exc:
        raise ValueError("invalid token") from exc
    if not hmac.compare_digest(_sign(raw), sig):
        raise ValueError("invalid token")
    padded = raw + "=" * (-len(raw) % 4)
    body = json.loads(base64.urlsafe_b64decode(padded.encode()))
    expires = datetime.fromisoformat(str(body["e"]).replace("Z", "+00:00"))
    if datetime.now(timezone.utc) > expires:
        raise ValueError("token expired")
    if body.get("d") not in {"approve", "deny"}:
        raise ValueError("invalid decision")
    return body


def consume_decision_token(token: str) -> dict[str, Any]:
    body = read_decision_token(token)
    if not get_alert_store().consume_token(body["n"], body["a"], body["d"]):
        raise ValueError("token already used")
    return body
