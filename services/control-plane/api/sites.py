"""Protected sites and Cloudflare-style watcher control."""

from __future__ import annotations

from typing import Any, Optional
from urllib.parse import urlparse

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel, Field

from api.auth_deps import require_dashboard_user, require_operator
from deps import get_store
from pkg.core.identifiers import now_iso
from pkg.detect.cloudflare import block_ip, set_security_level, verify_zone
from pkg.sites.dns import attach_instructions, points_to_edge, verify_txt
from pkg.sites.store import get_site_store
from pkg.sites.tls import is_lab_hostname, schedule_issue, tls_status

router = APIRouter()

MODES = {"observe", "protect", "under_attack"}
ATTACH = {"watcher", "cloudflare"}
EDGE_HOSTS = {"watch.korisec.com"}


def _origin_host(origin_url: str) -> str:
    return (urlparse(origin_url).hostname or "").strip().lower()


def _public_host(hostname: str) -> str:
    host = hostname.strip().lower().rstrip(".")
    return host[2:] if host.startswith("*.") else host


def _assert_origin_url(hostname: str, origin_url: str) -> None:
    if not origin_url.startswith(("http://", "https://")):
        raise HTTPException(status_code=400, detail="origin_url must be http(s)")
    origin_host = _origin_host(origin_url)
    if not origin_host:
        raise HTTPException(status_code=400, detail="origin_url must include a host")
    if origin_host in EDGE_HOSTS or origin_host == _public_host(hostname):
        raise HTTPException(
            status_code=400,
            detail="Your server URL must be the current app address, not watch.korisec.com or the public hostname.",
        )


class SiteCreate(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    hostname: str = Field(min_length=1, max_length=255)
    origin_url: str = Field(min_length=8, max_length=500)
    mode: str = "protect"
    attach: str = "watcher"


class SitePatch(BaseModel):
    name: Optional[str] = None
    hostname: Optional[str] = None
    origin_url: Optional[str] = None
    mode: Optional[str] = None
    attach: Optional[str] = None
    auto_escalate: Optional[bool] = None


class CloudflareConnect(BaseModel):
    zone_id: str
    api_token: str


def _tenant(user: dict) -> str:
    return str(user.get("tenant_id") or user["id"])


def _owned(site_id: str, tenant_id: str) -> dict[str, Any]:
    site = get_site_store().get_site(site_id)
    if site is None or site.get("tenant_id") != tenant_id:
        raise HTTPException(status_code=404, detail="site not found")
    return site


def _site_from_token(authorization: Optional[str]) -> dict[str, Any]:
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=401, detail="site token required")
    token = authorization.split(" ", 1)[1].strip()
    site = get_site_store().lookup_token(token)
    if site is None:
        raise HTTPException(status_code=401, detail="invalid site token")
    return site


@router.get("")
async def list_sites(user: dict = Depends(require_dashboard_user)):
    sites = get_site_store().list_sites(_tenant(user))
    for site in sites:
        site["tls"] = tls_status(site)
    return {"sites": sites, "count": len(sites)}


@router.post("")
async def create_site(body: SiteCreate, user: dict = Depends(require_dashboard_user)):
    if body.mode not in MODES:
        raise HTTPException(status_code=400, detail="mode must be observe, protect, or under_attack")
    if body.attach not in ATTACH:
        raise HTTPException(status_code=400, detail="attach must be watcher or cloudflare")
    _assert_origin_url(body.hostname, body.origin_url)
    try:
        site = get_site_store().create_site(
            tenant_id=_tenant(user),
            name=body.name,
            hostname=body.hostname,
            origin_url=body.origin_url,
            mode=body.mode,
            attach=body.attach,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"could not create site: {exc}") from exc
    token = site.pop("ingest_token", None)
    site.pop("challenge_secret", None)
    site.pop("cloudflare_token", None)
    dns = attach_instructions(site["hostname"], site.get("verify_token") or "")
    return {
        "site": site,
        "ingest_token": token,
        "dns": dns,
        "watcher": _watcher_instructions(site, token),
    }


@router.get("/runtime")
async def watcher_runtime(_ctx=Depends(require_operator)):
    """Hosted watcher pulls every protected site. Operator / automation only."""
    store = get_site_store()
    store.heartbeat_hosted()
    return {"sites": store.runtime_sites(), "generated_at": now_iso()}


@router.get("/install.sh")
async def install_script():
    script = """#!/usr/bin/env bash
set -euo pipefail
: "${KORISEC_API_BASE:?set KORISEC_API_BASE}"
: "${KORISEC_SITE_ID:?set KORISEC_SITE_ID}"
: "${KORISEC_SITE_TOKEN:?set KORISEC_SITE_TOKEN}"
: "${KORISEC_ORIGIN:?set KORISEC_ORIGIN}"
export KORISEC_WATCHER_MODE=site
export KORISEC_WATCHER_LISTEN="${KORISEC_WATCHER_LISTEN:-0.0.0.0:8080}"
python3 -m services.watcher
"""
    return PlainTextResponse(script, media_type="text/x-shellscript")


@router.get("/{site_id}")
async def get_site(site_id: str, user: dict = Depends(require_dashboard_user)):
    site = _owned(site_id, _tenant(user))
    site.pop("challenge_secret", None)
    site.pop("cloudflare_token", None)
    events = get_site_store().recent_events(
        tenant_id=_tenant(user), site_id=site_id, minutes=60, limit=50
    )
    blocks = get_site_store().list_blocks(site_id)
    dns = attach_instructions(site["hostname"], site.get("verify_token") or "")
    dns.update(points_to_edge(site["hostname"]))
    site["tls"] = tls_status(site)
    return {
        "site": site,
        "events": events,
        "blocks": blocks,
        "dns": dns,
        "tls": site["tls"],
        "inventory": site.get("inventory"),
    }


@router.post("/{site_id}/inventory")
async def scan_site_inventory(site_id: str, user: dict = Depends(require_dashboard_user)):
    site = _owned(site_id, _tenant(user))
    if not site.get("verified"):
        raise HTTPException(status_code=400, detail="verify DNS before scanning subdomains")
    from pkg.sites.inventory import scan_zone
    import json

    watched = [item["hostname"] for item in get_site_store().list_sites(_tenant(user)) if item.get("verified")]
    inventory = scan_zone(site["hostname"], watched)
    get_site_store().update_site(
        site_id,
        inventory_json=json.dumps(inventory),
        inventory_at=now_iso(),
    )
    return {"inventory": inventory}


@router.post("/{site_id}/verify")
async def verify_site(site_id: str, user: dict = Depends(require_dashboard_user)):
    site = _owned(site_id, _tenant(user))
    token = site.get("verify_token") or ""
    check = verify_txt(site["hostname"], token)
    edge = points_to_edge(site["hostname"])
    if check["verified"]:
        updated = get_site_store().update_site(site_id, verified=True, verified_at=now_iso())
    else:
        updated = site
    if updated:
        updated.pop("challenge_secret", None)
        updated.pop("cloudflare_token", None)
        if check["verified"]:
            schedule_issue(updated)
        updated["tls"] = tls_status(updated)
    dns = attach_instructions(site["hostname"], token)
    dns.update(check)
    dns.update(edge)
    return {
        "site": updated,
        "dns": dns,
        "tls": (updated or {}).get("tls"),
        "verified": bool(check["verified"]),
    }


@router.post("/{site_id}/tls")
async def issue_site_tls(site_id: str, user: dict = Depends(require_dashboard_user)):
    site = _owned(site_id, _tenant(user))
    if not site.get("verified"):
        raise HTTPException(status_code=400, detail="verify DNS before issuing a certificate")
    status = tls_status(site)
    if status.get("state") == "pending_certificate":
        schedule_issue(site)
        status = tls_status(site)
        status["detail"] = "Certificate issuance started. Refresh in a minute if HTTPS is still pending."
    site.pop("challenge_secret", None)
    site.pop("cloudflare_token", None)
    site["tls"] = status
    return {"site": site, "tls": status}


@router.patch("/{site_id}")
async def patch_site(site_id: str, body: SitePatch, user: dict = Depends(require_dashboard_user)):
    site = _owned(site_id, _tenant(user))
    fields = {k: v for k, v in body.model_dump().items() if v is not None}
    if "name" in fields:
        fields["name"] = str(fields["name"]).strip()
        if not fields["name"]:
            raise HTTPException(status_code=400, detail="name is required")
    if "hostname" in fields:
        fields["hostname"] = str(fields["hostname"]).strip().lower().rstrip(".")
        if not fields["hostname"]:
            raise HTTPException(status_code=400, detail="hostname is required")
        taken = get_site_store().get_by_hostname(fields["hostname"])
        if taken and taken.get("site_id") != site_id:
            raise HTTPException(status_code=409, detail="hostname already attached")
    if "mode" in fields and fields["mode"] not in MODES:
        raise HTTPException(status_code=400, detail="invalid mode")
    next_host = fields.get("hostname") or site.get("hostname") or ""
    next_origin = fields.get("origin_url") or site.get("origin_url") or ""
    if "origin_url" in fields or "hostname" in fields:
        _assert_origin_url(next_host, next_origin)
    hostname_changed = "hostname" in fields and fields["hostname"] != (site.get("hostname") or "")
    if hostname_changed:
        lab = is_lab_hostname(fields["hostname"])
        fields["verified"] = lab
        fields["verified_at"] = now_iso() if lab else None
        fields["inventory_json"] = None
        fields["inventory_at"] = None
    if "mode" in fields:
        if fields["mode"] == "under_attack":
            fields["auto_escalated"] = False
            fields["challenge_scope"] = "all"
            fields["rate_limit_per_min"] = 20
            fields["auth_rate_limit_per_min"] = 5
        else:
            fields["auto_escalated"] = False
            fields["baseline_mode"] = fields["mode"]
            fields["challenge_scope"] = "probes"
            fields["rate_limit_per_min"] = 60
            fields["auth_rate_limit_per_min"] = 12
    try:
        updated = get_site_store().update_site(site_id, **fields)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"could not update site: {exc}") from exc
    if updated and fields.get("mode") and site.get("cloudflare_connected"):
        _sync_cloudflare_mode(updated, fields["mode"])
    if updated:
        updated.pop("challenge_secret", None)
        updated.pop("cloudflare_token", None)
        updated["tls"] = tls_status(updated)
    return {"site": updated, "reverify": hostname_changed and not bool((updated or {}).get("verified"))}


@router.post("/{site_id}/rotate-token")
async def rotate_token(site_id: str, user: dict = Depends(require_dashboard_user)):
    _owned(site_id, _tenant(user))
    token = get_site_store().rotate_token(site_id)
    site = get_site_store().get_site(site_id) or {}
    site.pop("challenge_secret", None)
    site.pop("cloudflare_token", None)
    return {"ingest_token": token, "watcher": _watcher_instructions(site, token)}


@router.post("/{site_id}/cloudflare")
async def connect_cloudflare(
    site_id: str, body: CloudflareConnect, user: dict = Depends(require_dashboard_user)
):
    site = _owned(site_id, _tenant(user))
    try:
        zone = verify_zone(body.api_token, body.zone_id)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    updated = get_site_store().update_site(
        site_id,
        attach="cloudflare",
        cloudflare_zone_id=body.zone_id,
        cloudflare_token=body.api_token,
        hostname=zone.get("name") or site["hostname"],
    )
    if updated:
        _sync_cloudflare_mode(updated, updated.get("mode") or "protect")
        updated.pop("challenge_secret", None)
        updated.pop("cloudflare_token", None)
    return {"site": updated, "zone": zone}


@router.delete("/{site_id}")
async def delete_site(site_id: str, user: dict = Depends(require_dashboard_user)):
    _owned(site_id, _tenant(user))
    get_site_store().delete_site(site_id)
    return {"deleted": True, "site_id": site_id}


@router.post("/{site_id}/heartbeat")
async def site_heartbeat(site_id: str, authorization: Optional[str] = Header(default=None)):
    site = _site_from_token(authorization)
    if site["site_id"] != site_id:
        raise HTTPException(status_code=403, detail="token does not match site")
    get_site_store().heartbeat(site_id, "online")
    return {"ok": True, "mode": site["mode"], "last_seen": now_iso()}


@router.get("/{site_id}/edge-policy")
async def edge_policy(site_id: str, authorization: Optional[str] = Header(default=None)):
    site = _site_from_token(authorization)
    if site["site_id"] != site_id:
        raise HTTPException(status_code=403, detail="token does not match site")
    get_site_store().heartbeat(site_id, "online")
    return {
        "site_id": site_id,
        "mode": site["mode"],
        "origin_url": site["origin_url"],
        "hostname": site["hostname"],
        "challenge_secret": site["challenge_secret"],
        "blocks": [b["ip"] for b in get_site_store().list_blocks(site_id)],
        "challenge_html": site["mode"] in ("protect", "under_attack"),
        "challenge_scope": site.get("challenge_scope") or ("all" if site["mode"] == "under_attack" else "probes"),
        "rate_limit_per_min": site.get("rate_limit_per_min") or (20 if site["mode"] == "under_attack" else 60),
        "auth_rate_limit_per_min": site.get("auth_rate_limit_per_min") or (5 if site["mode"] == "under_attack" else 12),
        "auto_escalate": site.get("auto_escalate", True),
        "auto_escalated": site.get("auto_escalated", False),
    }


@router.post("/{site_id}/probe")
async def probe_site(site_id: str, user: dict = Depends(require_dashboard_user)):
    """Dashboard UAT: send a short burst of failed-login shaped events through correlation."""
    site = _owned(site_id, _tenant(user))
    from api.events import ingest_normalized_batch

    events = []
    for i, path in enumerate(("/login", "/login", "/auth/verify-otp", "/.env", "/wp-admin")):
        events.append(
            {
                "endpoint": path,
                "method": "POST" if "login" in path or "otp" in path else "GET",
                "ip": f"203.0.113.{10 + i}",
                "status_code": 401 if "login" in path or "otp" in path else 404,
                "success": False,
                "user_agent": "KoriSec-Site-Probe",
            }
        )
    result = await ingest_normalized_batch(
        events,
        tenant_id=_tenant(user),
        site=site,
        source_agent="dashboard.probe",
    )
    return result


def _watcher_instructions(site: dict[str, Any], token: Optional[str]) -> dict[str, Any]:
    return {
        "listen_hint": "Point the site hostname at the watcher, or run the watcher in front of origin.",
        "env": {
            "KORISEC_API_BASE": "https://api.korisec.com",
            "KORISEC_SITE_ID": site.get("site_id"),
            "KORISEC_SITE_TOKEN": token or "<rotate token to reveal>",
            "KORISEC_ORIGIN": site.get("origin_url"),
        },
        "command": "curl -fsSL https://api.korisec.com/sites/install.sh | bash",
    }


def _sync_cloudflare_mode(site: dict[str, Any], mode: str) -> None:
    token = site.get("cloudflare_token")
    zone = site.get("cloudflare_zone_id")
    if not token or not zone:
        return
    level = {"observe": "essentially_off", "protect": "medium", "under_attack": "under_attack"}.get(
        mode, "medium"
    )
    try:
        set_security_level(token, zone, level)
        if mode == "under_attack":
            for block in get_site_store().list_blocks(site["site_id"]):
                try:
                    block_ip(token, zone, block["ip"])
                except Exception:
                    pass
    except Exception:
        pass
