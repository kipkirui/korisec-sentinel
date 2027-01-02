"""DNS ownership and edge-pointing checks for protected sites."""

from __future__ import annotations

import os
import subprocess
from typing import Any

EDGE_HOST = os.getenv("KORISEC_EDGE_HOST", "watch.korisec.com")
EDGE_IP = os.getenv("KORISEC_EDGE_IP", "15.235.147.167")


def _dig(name: str, rtype: str) -> list[str]:
    try:
        out = subprocess.check_output(
            ["dig", "+short", rtype, name],
            timeout=8,
            text=True,
            stderr=subprocess.DEVNULL,
        )
    except Exception:
        return []
    values = []
    for line in out.splitlines():
        item = line.strip().strip('"')
        if item:
            values.append(item)
    return values


def _zone_name(hostname: str) -> str:
    host = hostname.strip().lower().rstrip(".")
    if host.startswith("*."):
        return host[2:]
    return host


def txt_records(hostname: str) -> list[str]:
    host = _zone_name(hostname)
    names = [host, f"_korisec.{host}", f"_korisec-challenge.{host}"]
    if hostname.strip().startswith("*."):
        names.extend([hostname.strip().lower(), f"_korisec.{hostname.strip().lower()}"])
    found: list[str] = []
    for name in names:
        found.extend(_dig(name, "TXT"))
    return found


def verify_txt(hostname: str, token: str) -> dict[str, Any]:
    expected = f"ksec-verify={token}"
    records = txt_records(hostname)
    ok = any(expected in record.replace('"', "") for record in records)
    return {"verified": ok, "expected": expected, "records": records}


def points_to_edge(hostname: str) -> dict[str, Any]:
    lookup = _zone_name(hostname) if hostname.strip().startswith("*.") else hostname
    cnames = [c.rstrip(".").lower() for c in _dig(lookup, "CNAME")]
    addresses = _dig(lookup, "A")
    edge_ips = set(_dig(EDGE_HOST, "A") + [EDGE_IP])
    ok = EDGE_HOST in cnames or any(ip in edge_ips for ip in addresses)
    return {
        "points_to_edge": ok,
        "cname": cnames,
        "addresses": addresses,
        "edge_host": EDGE_HOST,
        "edge_ip": EDGE_IP,
    }


def attach_instructions(hostname: str, token: str) -> dict[str, Any]:
    host = _zone_name(hostname)
    return {
        "txt_name": host,
        "txt_alt_name": f"_korisec.{host}",
        "txt_value": f"ksec-verify={token}",
        "cname_name": hostname,
        "cname_target": EDGE_HOST,
        "a_record": EDGE_IP,
        "edge_host": EDGE_HOST,
        "note": (
            "Verify the TXT record first. For hosted HTTPS, point an A record at the KoriSec edge IP "
            "(DNS only) so the edge can issue a certificate for this hostname. "
            "If you keep Cloudflare on your zone, leave that certificate in place and set the Cloudflare origin to watch.korisec.com. "
            "Your server URL stays the address of the app itself. "
            "A CNAME onto the proxied watch.korisec.com name cannot present your certificate. "
            "Until a certificate exists, HTTP still reaches the watcher."
        ),
    }
