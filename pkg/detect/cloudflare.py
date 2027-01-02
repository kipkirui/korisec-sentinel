"""Cloudflare zone helpers: verify, Under Attack mode, IP access rules."""

from __future__ import annotations

from typing import Any, Optional

import httpx

API = "https://api.cloudflare.com/client/v4"


def _headers(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}", "Content-Type": "application/json"}


def verify_zone(token: str, zone_id: str) -> dict[str, Any]:
    with httpx.Client(timeout=15.0) as client:
        resp = client.get(f"{API}/zones/{zone_id}", headers=_headers(token))
        data = resp.json()
    if resp.status_code >= 400 or not data.get("success"):
        raise RuntimeError(_cf_error(data, resp.status_code))
    result = data.get("result") or {}
    return {"zone_id": result.get("id"), "name": result.get("name"), "status": result.get("status")}


def set_security_level(token: str, zone_id: str, level: str) -> dict[str, Any]:
    with httpx.Client(timeout=15.0) as client:
        resp = client.patch(
            f"{API}/zones/{zone_id}/settings/security_level",
            headers=_headers(token),
            json={"value": level},
        )
        data = resp.json()
    if resp.status_code >= 400 or not data.get("success"):
        raise RuntimeError(_cf_error(data, resp.status_code))
    return data.get("result") or {}


def block_ip(token: str, zone_id: str, ip: str, note: str = "KoriSec campaign block") -> dict[str, Any]:
    with httpx.Client(timeout=15.0) as client:
        resp = client.post(
            f"{API}/zones/{zone_id}/firewall/access_rules/rules",
            headers=_headers(token),
            json={
                "mode": "block",
                "configuration": {"target": "ip", "value": ip},
                "notes": note[:100],
            },
        )
        data = resp.json()
    if resp.status_code >= 400 or not data.get("success"):
        raise RuntimeError(_cf_error(data, resp.status_code))
    return data.get("result") or {}


def _cf_error(data: dict[str, Any], status: int) -> str:
    errors = data.get("errors") or []
    if errors:
        return str(errors[0].get("message") or errors[0])
    return f"Cloudflare API error ({status})"
