"""Return auto-escalated sites to baseline after a quiet window.

Cloudflare-style Under Attack mode is temporary: once hostile traffic stops,
the watcher drops back to Protect and restores normal rate limits.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any, Optional

from pkg.detect.cloudflare import set_security_level
from pkg.sites.store import SiteStore, get_site_store

QUIET_SECONDS = int(os.getenv("KORISEC_WATCHER_QUIET_SECONDS", "600"))


def _parse_iso(value: Optional[str]) -> Optional[datetime]:
    if not value:
        return None
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None


def tick_sites(sites: Optional[SiteStore] = None) -> list[dict[str, Any]]:
    store = sites or get_site_store()
    recovered: list[dict[str, Any]] = []
    now = datetime.now(timezone.utc)
    for row in store.list_sites():
        site = store.get_site(row["site_id"])
        if site is None:
            continue
        last = _parse_iso(site.get("last_attack_at"))
        tightened = (
            int(site.get("rate_limit_per_min") or 60) < 60
            or int(site.get("auth_rate_limit_per_min") or 12) < 12
            or (site.get("challenge_scope") or "probes") != "probes"
            or bool(site.get("auto_escalated"))
        )
        if not tightened:
            continue
        if last is None or (now - last).total_seconds() < QUIET_SECONDS:
            continue
        restored = store.restore_quiet(site["site_id"])
        if restored and restored.get("cloudflare_connected"):
            token = restored.get("cloudflare_token")
            zone = restored.get("cloudflare_zone_id")
            if token and zone:
                level = {
                    "observe": "essentially_off",
                    "protect": "medium",
                    "under_attack": "under_attack",
                }.get(restored.get("mode") or "protect", "medium")
                try:
                    set_security_level(token, zone, level)
                except Exception:
                    pass
        if restored:
            restored.pop("challenge_secret", None)
            restored.pop("cloudflare_token", None)
            recovered.append(restored)
    return recovered
