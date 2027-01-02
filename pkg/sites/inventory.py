"""Discover subdomains for a verified zone without putting them in path."""

from __future__ import annotations

from typing import Any

import httpx

from pkg.sites.dns import _dig, points_to_edge
from pkg.sites.tls import is_lab_hostname, normalize_hostname

COMMON_LABELS = (
    "www",
    "api",
    "app",
    "admin",
    "staging",
    "dev",
    "test",
    "portal",
    "dashboard",
    "cdn",
    "static",
    "mail",
    "vpn",
    "git",
    "status",
    "docs",
    "shop",
    "blog",
    "login",
    "auth",
    "sso",
    "checkout",
)
SECOND_LEVEL = {"co", "com", "org", "net", "ac", "gov", "edu"}


def zone_for(hostname: str) -> str:
    host = normalize_hostname(hostname)
    if host.startswith("*."):
        host = host[2:]
    parts = [p for p in host.split(".") if p]
    if len(parts) >= 3 and parts[-2] in SECOND_LEVEL and len(parts[-1]) == 2:
        return ".".join(parts[-3:])
    if len(parts) >= 2:
        return ".".join(parts[-2:])
    return host


def _resolves(hostname: str) -> dict[str, Any]:
    addresses = [item for item in _dig(hostname, "A") if item and item[0].isdigit()]
    cnames = [c.rstrip(".").lower() for c in _dig(hostname, "CNAME")]
    live = bool(addresses or cnames)
    edge = points_to_edge(hostname) if live else {"points_to_edge": False}
    return {
        "hostname": hostname,
        "live": live,
        "addresses": addresses,
        "cname": cnames,
        "points_to_edge": bool(edge.get("points_to_edge")),
    }


def _crtsh_names(zone: str) -> list[str]:
    names: set[str] = set()
    rows = []
    for _attempt in range(2):
        try:
            resp = httpx.get(
                "https://crt.sh/",
                params={"q": f"%.{zone}", "output": "json"},
                timeout=8.0,
                headers={"User-Agent": "KoriSec-Cloud"},
            )
            if resp.status_code == 200:
                rows = resp.json()
                break
        except Exception:
            rows = []
    if not rows:
        return []
    for row in rows[:400]:
        raw = str(row.get("name_value") or "")
        for item in raw.splitlines():
            host = item.strip().lower().rstrip(".")
            if host.startswith("*."):
                host = host[2:]
            if host == zone or host.endswith("." + zone):
                names.add(host)
    return sorted(names)


def scan_zone(hostname: str, watched: list[str]) -> dict[str, Any]:
    host = normalize_hostname(hostname)
    if is_lab_hostname(host):
        return {
            "zone": host,
            "hosts": [],
            "unwatched_live": [],
            "detail": "Lab hostnames stay local and are not scanned for public subdomains.",
        }
    zone = zone_for(host)
    watched_set = {normalize_hostname(item) for item in watched}
    wildcard = f"*.{zone}"
    candidates = {zone, host if not host.startswith("*.") else zone}
    for label in COMMON_LABELS:
        candidates.add(f"{label}.{zone}")
    for item in watched:
        name = normalize_hostname(item)
        if name == zone or name.endswith("." + zone):
            candidates.add(name[2:] if name.startswith("*.") else name)
    candidates.update(_crtsh_names(zone))

    hosts = []
    for name in sorted(candidates):
        if name != zone and not name.endswith("." + zone):
            continue
        info = _resolves(name)
        covered = (
            name in watched_set
            or wildcard in watched_set
            or any(item.startswith("*.") and name.endswith(item[1:]) for item in watched_set)
        )
        info["watched"] = covered
        hosts.append(info)

    live = [item for item in hosts if item["live"]]
    unwatched = [item["hostname"] for item in live if not item["watched"]]
    return {
        "zone": zone,
        "hosts": live,
        "unwatched_live": unwatched,
        "detail": (
            f"{len(unwatched)} live hostname(s) on {zone} are not watched yet."
            if unwatched
            else f"Every discovered live hostname on {zone} is already watched."
        ),
    }
