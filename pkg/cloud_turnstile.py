"""Cloudflare Turnstile verification for KoriSec Cloud."""

from __future__ import annotations

import logging
import os

import httpx

logger = logging.getLogger("korisec.turnstile")

VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"


def _secret() -> str:
    return os.environ.get("TURNSTILE_SECRET_KEY", "").strip()


def _site_key() -> str:
    return os.environ.get("TURNSTILE_SITE_KEY", "").strip()


def turnstile_enabled() -> bool:
    return bool(_secret() and _site_key())


def public_turnstile_config() -> dict:
    if not turnstile_enabled():
        return {"turnstile_site_key": None, "enabled": False}
    return {"turnstile_site_key": _site_key(), "enabled": True}


async def verify_turnstile(token: str | None, remote_ip: str | None = None) -> bool:
    if not turnstile_enabled():
        return True
    if not token or not str(token).strip():
        return False
    payload = {"secret": _secret(), "response": str(token).strip()}
    # remoteip is optional; a mismatched proxy address causes false rejects.
    _ = remote_ip
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            res = await client.post(VERIFY_URL, data=payload)
            res.raise_for_status()
            data = res.json()
    except Exception:
        logger.exception("turnstile verify request failed")
        return False
    if not data.get("success"):
        logger.warning("turnstile rejected: %s", data.get("error-codes"))
        return False
    return True
