"""TLS status and certificate issuance for hosted watcher hostnames."""

from __future__ import annotations

import os
import re
import subprocess
import threading
from pathlib import Path
from typing import Any, Optional

from pkg.sites.dns import EDGE_IP, points_to_edge

HOST_RE = re.compile(
    r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$"
)
LAB_SUFFIXES = (".local", ".localhost")
ISSUE_BIN = os.getenv("KORISEC_EDGE_CERT_BIN", "/usr/local/sbin/korisec-edge-cert")
LE_LIVE = Path("/etc/letsencrypt/live")
_LOCK = threading.Lock()
_INFLIGHT: set[str] = set()


def normalize_hostname(hostname: str) -> str:
    return hostname.split(":")[0].strip().lower().rstrip(".")


def is_lab_hostname(hostname: str) -> bool:
    host = normalize_hostname(hostname)
    return host in {"localhost", "127.0.0.1"} or host.endswith(LAB_SUFFIXES)


def valid_public_hostname(hostname: str) -> bool:
    host = normalize_hostname(hostname)
    return bool(HOST_RE.match(host)) and not is_lab_hostname(host)


def cert_live_dir(hostname: str) -> Path:
    return LE_LIVE / normalize_hostname(hostname)


def certificate_ready(hostname: str) -> bool:
    live = cert_live_dir(hostname)
    return (live / "fullchain.pem").is_file() and (live / "privkey.pem").is_file()


def nginx_site_path(hostname: str) -> Path:
    safe = normalize_hostname(hostname).replace("/", "")
    return Path(f"/etc/nginx/sites-enabled/korisec-edge-{safe}")


def direct_to_origin(hostname: str) -> dict[str, Any]:
    edge = points_to_edge(hostname)
    addresses = [item for item in edge.get("addresses") or [] if re.match(r"^\d+\.\d+\.\d+\.\d+$", item)]
    origin = EDGE_IP in addresses
    return {
        "direct_to_origin": origin,
        "addresses": edge.get("addresses") or [],
        "cname": edge.get("cname") or [],
        "edge_ip": EDGE_IP,
        "points_to_edge": bool(edge.get("points_to_edge")),
    }


def tls_status(site: dict[str, Any]) -> dict[str, Any]:
    hostname = normalize_hostname(str(site.get("hostname") or ""))
    verified = bool(site.get("verified"))
    cdn = bool(site.get("cloudflare_connected"))
    if hostname.startswith("*."):
        return {
            "state": "wildcard",
            "ready": False,
            "hostname": hostname,
            "detail": "Wildcard watch needs a DNS-issued certificate for this zone. Attach exact hostnames for automatic Let's Encrypt, or terminate TLS on your CDN.",
        }
    if is_lab_hostname(hostname):
        return {
            "state": "not_required",
            "ready": True,
            "hostname": hostname,
            "detail": "Lab hostnames stay on the local watcher and do not need a public certificate.",
        }
    if certificate_ready(hostname) and nginx_site_path(hostname).exists():
        return {
            "state": "ready",
            "ready": True,
            "hostname": hostname,
            "detail": "The edge presents a Let's Encrypt certificate for this hostname.",
        }
    if cdn:
        return {
            "state": "customer_cdn",
            "ready": True,
            "hostname": hostname,
            "detail": "Your Cloudflare zone keeps the visitor certificate. Point that zone at the watcher origin.",
        }
    if not verified:
        return {
            "state": "pending_dns",
            "ready": False,
            "hostname": hostname,
            "detail": "Verify the DNS TXT record before the hosted watcher or certificate issuance starts.",
        }
    routing = direct_to_origin(hostname)
    if not routing["direct_to_origin"]:
        return {
            "state": "waiting_for_a_record",
            "ready": False,
            "hostname": hostname,
            "detail": (
                f"Set an A record for {hostname} to {EDGE_IP} (DNS only). "
                "A CNAME onto the Cloudflare-proxied watch.korisec.com name cannot present your certificate. "
                "Until then the watcher can still see HTTP, and HTTPS will not match this hostname."
            ),
            **routing,
        }
    return {
        "state": "pending_certificate",
        "ready": False,
        "hostname": hostname,
        "detail": (
            "The hostname points at the origin. HTTP reaches the watcher now. "
            "HTTPS stays pending until Let's Encrypt issues a certificate for this name."
        ),
        **routing,
    }


def issue_certificate(hostname: str) -> dict[str, Any]:
    host = normalize_hostname(hostname)
    if not valid_public_hostname(host):
        return {"ok": False, "hostname": host, "detail": "hostname is not a public DNS name"}
    if not Path(ISSUE_BIN).is_file():
        return {"ok": False, "hostname": host, "detail": "certificate helper is not installed"}
    try:
        proc = subprocess.run(
            ["sudo", "-n", ISSUE_BIN, host],
            capture_output=True,
            text=True,
            timeout=120,
        )
    except Exception as exc:
        return {"ok": False, "hostname": host, "detail": str(exc)}
    output = ((proc.stdout or "") + "\n" + (proc.stderr or "")).strip()
    ready = proc.returncode == 0 and certificate_ready(host)
    return {
        "ok": ready,
        "hostname": host,
        "detail": output[-1200:] if output else ("issued" if ready else f"exit {proc.returncode}"),
    }


def schedule_issue(site: dict[str, Any]) -> None:
    status = tls_status(site)
    if status.get("ready") or status.get("state") != "pending_certificate":
        return
    hostname = status["hostname"]
    with _LOCK:
        if hostname in _INFLIGHT:
            return
        _INFLIGHT.add(hostname)

    def _run() -> None:
        try:
            issue_certificate(hostname)
        finally:
            with _LOCK:
                _INFLIGHT.discard(hostname)

    threading.Thread(target=_run, name=f"tls-{hostname}", daemon=True).start()


def issue_pending(sites: Optional[list[dict[str, Any]]] = None) -> list[dict[str, Any]]:
    from pkg.sites.store import get_site_store

    rows = sites if sites is not None else get_site_store().list_sites()
    results = []
    for site in rows:
        full = get_site_store().get_site(site["site_id"]) if site.get("site_id") else site
        if not full or not full.get("verified"):
            continue
        status = tls_status(full)
        if status.get("state") != "pending_certificate":
            results.append({"hostname": full.get("hostname"), "skipped": status.get("state")})
            continue
        results.append(issue_certificate(full["hostname"]))
    return results


if __name__ == "__main__":
    for item in issue_pending():
        print(item)
