"""Cloudflare-style reverse-proxy watcher.

Sits in front of an origin, scores every request, challenges or rate-limits
suspicious clients, and ships RawEvents to the control plane.
"""

from __future__ import annotations

import hashlib
import hmac
import os
import time
from collections import defaultdict, deque
from datetime import datetime, timezone
from typing import Any, Optional
from urllib.parse import urljoin
from uuid import uuid4

import httpx
from fastapi import FastAPI, Request, Response
from fastapi.responses import HTMLResponse, JSONResponse

AUTH_MARKERS = ("otp", "verify", "auth", "login", "password", "session")
PROBE_MARKERS = ("/.env", "/.git", "/wp-admin", "/admin", "/phpmyadmin", "/config", "/actuator")
HOP = {"host", "content-length", "connection", "keep-alive", "transfer-encoding", "accept-encoding"}

app = FastAPI(title="KoriSec Watcher", version="0.1.2")

API_BASE = os.getenv("KORISEC_API_BASE", "http://127.0.0.1:18080").rstrip("/")
MODE = os.getenv("KORISEC_WATCHER_MODE", "hosted")
SITE_ID = os.getenv("KORISEC_SITE_ID", "")
SITE_TOKEN = os.getenv("KORISEC_SITE_TOKEN", "")
ORIGIN = os.getenv("KORISEC_ORIGIN", "").rstrip("/")
OPERATOR_KEY = os.getenv("KORISEC_API_KEY", "")

_sites: dict[str, dict[str, Any]] = {}
_rates: dict[str, deque] = defaultdict(deque)
_last_refresh = 0.0


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _client_ip(request: Request) -> str:
    forwarded = request.headers.get("cf-connecting-ip") or request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip()
    return request.client.host if request.client else "0.0.0.0"


def _refresh_sites() -> None:
    global _last_refresh
    if time.time() - _last_refresh < 3:
        return
    _last_refresh = time.time()
    try:
        if MODE == "hosted":
            headers = {"Authorization": f"Bearer {OPERATOR_KEY}"} if OPERATOR_KEY else {}
            resp = httpx.get(f"{API_BASE}/sites/runtime", headers=headers, timeout=5.0)
            if resp.status_code == 200:
                _sites.clear()
                for site in resp.json().get("sites") or []:
                    _sites[site["hostname"]] = site
        elif SITE_ID and SITE_TOKEN:
            resp = httpx.get(
                f"{API_BASE}/sites/{SITE_ID}/edge-policy",
                headers={"Authorization": f"Bearer {SITE_TOKEN}"},
                timeout=5.0,
            )
            if resp.status_code == 200:
                policy = resp.json()
                host = policy.get("hostname") or "localhost"
                _sites[host] = {
                    "site_id": SITE_ID,
                    "hostname": host,
                    "origin_url": policy.get("origin_url") or ORIGIN,
                    "mode": policy.get("mode") or "protect",
                    "challenge_secret": policy.get("challenge_secret") or SITE_TOKEN,
                    "blocks": policy.get("blocks") or [],
                    "token": SITE_TOKEN,
                    "rate_limit_per_min": policy.get("rate_limit_per_min") or 60,
                    "auth_rate_limit_per_min": policy.get("auth_rate_limit_per_min") or 12,
                    "challenge_scope": policy.get("challenge_scope") or "probes",
                }
                httpx.post(
                    f"{API_BASE}/sites/{SITE_ID}/heartbeat",
                    headers={"Authorization": f"Bearer {SITE_TOKEN}"},
                    timeout=5.0,
                )
    except httpx.RequestError:
        pass


def _site_for(request: Request) -> Optional[dict[str, Any]]:
    _refresh_sites()
    host = (request.headers.get("host") or "").split(":")[0].lower()
    if host in _sites:
        return _sites[host]
    parts = host.split(".")
    for i in range(1, len(parts) - 1):
        wildcard = "*." + ".".join(parts[i:])
        if wildcard in _sites:
            return _sites[wildcard]
    if MODE != "hosted" and _sites:
        return next(iter(_sites.values()))
    if MODE != "hosted" and ORIGIN:
        return {
            "site_id": SITE_ID,
            "hostname": host,
            "origin_url": ORIGIN,
            "mode": "protect",
            "challenge_secret": SITE_TOKEN or "dev",
            "blocks": [],
            "token": SITE_TOKEN,
        }
    return None


def _rate_ok(key: str, limit: int) -> bool:
    now = time.time()
    bucket = _rates[key]
    while bucket and now - bucket[0] > 60:
        bucket.popleft()
    if len(bucket) >= limit:
        return False
    bucket.append(now)
    return True


def _challenge_cookie(secret: str, ip: str) -> str:
    day = datetime.now(timezone.utc).strftime("%Y%m%d")
    return hmac.new(secret.encode(), f"{ip}:{day}".encode(), hashlib.sha256).hexdigest()


def _challenged(request: Request, site: dict[str, Any], ip: str) -> bool:
    expected = _challenge_cookie(site.get("challenge_secret") or "dev", ip)
    got = request.cookies.get("ks_clearance") or ""
    return hmac.compare_digest(got, expected)


def _event_type(path: str, status: int) -> str:
    low = path.lower()
    if any(m in low for m in AUTH_MARKERS):
        return "AuthAttempt"
    if status == 429:
        return "RateLimitHit"
    if status >= 400 or any(m in low for m in PROBE_MARKERS):
        return "EndpointProbe"
    return "TrafficAnomaly"


def _emit(site: dict[str, Any], request: Request, ip: str, status: int, extra: Optional[dict] = None) -> None:
    path = request.url.path or "/"
    event = {
        "id": str(uuid4()),
        "timestamp": _now(),
        "source_agent": "watcher.edge",
        "correlation_id": str(uuid4()),
        "tenant_id": site.get("tenant_id"),
        "event_type": _event_type(path, status),
        "normalized": {
            "endpoint": path,
            "method": request.method,
            "ip": ip,
            "status_code": status,
            "success": status < 400,
            "user_agent": request.headers.get("user-agent"),
            "timestamp_observed": _now(),
            "site_id": site.get("site_id"),
            "hostname": site.get("hostname"),
        },
        "raw": {"site_id": site.get("site_id"), **(extra or {})},
    }
    token = site.get("token") or SITE_TOKEN or OPERATOR_KEY
    if not token:
        return
    try:
        httpx.post(
            f"{API_BASE}/events",
            json=event,
            headers={"Authorization": f"Bearer {token}"},
            timeout=4.0,
        )
    except httpx.RequestError:
        pass


def _challenge_page(site: dict[str, Any], ip: str, auto: bool = False) -> HTMLResponse:
    cookie = _challenge_cookie(site.get("challenge_secret") or "dev", ip)
    auto_js = (
        'fetch("/__ks/clearance",{credentials:"same-origin"}).then(()=>location.reload());'
        if auto
        else 'document.cookie="ks_clearance=' + cookie + '; Path=/; SameSite=Lax";'
    )
    button = "" if auto else '<form method="GET" action="/__ks/clearance"><button type="submit">Continue</button></form>'
    html = f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Checking your browser — KoriSec</title>
<style>
body{{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:Inter,system-ui,sans-serif;background:#0a0a0a;color:#f8fafc}}
.card{{max-width:420px;padding:2rem;border:1px solid #1f2937;border-radius:16px;background:#111827}}
h1{{font-size:1.25rem;margin:0 0 .75rem}}
p{{color:#94a3b8;line-height:1.5}}
button{{margin-top:1rem;background:#22d3ee;color:#082f49;border:0;border-radius:999px;padding:.7rem 1.1rem;font-weight:600;cursor:pointer}}
</style></head>
<body><div class="card">
<h1>Checking your browser before you continue</h1>
<p>This site is protected by KoriSec. Confirm you are a real visitor to continue to {site.get("hostname") or "the origin"}.</p>
{button}
</div>
<script>{auto_js}</script>
</body></html>"""
    return HTMLResponse(html, status_code=403)


@app.get("/health")
async def health():
    _refresh_sites()
    return {"status": "ok", "sites": len(_sites), "mode": MODE}


@app.api_route("/__ks/clearance", methods=["GET", "POST"])
async def clearance(request: Request):
    site = _site_for(request)
    if not site:
        return JSONResponse({"detail": "unknown site"}, status_code=404)
    ip = _client_ip(request)
    cookie = _challenge_cookie(site.get("challenge_secret") or "dev", ip)
    resp = Response(status_code=302, headers={"Location": "/"})
    resp.set_cookie("ks_clearance", cookie, httponly=False, samesite="lax")
    _emit(site, request, ip, 200, {"challenge": "passed"})
    return resp


@app.api_route("/{path:path}", methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"])
async def proxy(path: str, request: Request):
    site = _site_for(request)
    if not site:
        return JSONResponse({"detail": "no protected site for this host"}, status_code=404)

    ip = _client_ip(request)
    mode = site.get("mode") or "protect"
    req_path = "/" + path if path else "/"

    if ip in set(site.get("blocks") or []):
        _emit(site, request, ip, 403, {"decision": "block"})
        return JSONResponse({"detail": "blocked by KoriSec"}, status_code=403)

    authish = any(m in req_path.lower() for m in AUTH_MARKERS)
    limit = int(site.get("auth_rate_limit_per_min") or (5 if mode == "under_attack" else 12)) if authish else int(
        site.get("rate_limit_per_min") or (20 if mode == "under_attack" else 60)
    )
    if mode != "observe" and not _rate_ok(f"{site.get('site_id')}:{ip}:{int(authish)}", limit):
        _emit(site, request, ip, 429, {"decision": "rate_limit"})
        return JSONResponse({"detail": "rate limited by KoriSec"}, status_code=429)

    accept = request.headers.get("accept") or ""
    html_nav = "text/html" in accept or req_path == "/"
    scope = site.get("challenge_scope") or ("all" if mode == "under_attack" else "probes")
    probe = any(m in req_path.lower() for m in PROBE_MARKERS)
    needs_challenge = False
    if mode != "observe":
        if mode == "under_attack" or scope == "all":
            needs_challenge = True
        elif scope == "html":
            needs_challenge = html_nav or probe
        else:
            needs_challenge = probe
    if needs_challenge and not _challenged(request, site, ip):
        _emit(site, request, ip, 403, {"decision": "challenge"})
        return _challenge_page(site, ip, auto=(mode == "under_attack" or scope == "all"))

    origin = (site.get("origin_url") or ORIGIN).rstrip("/") + "/"
    url = urljoin(origin, path)
    if request.url.query:
        url = f"{url}?{request.url.query}"
    headers = {k: v for k, v in request.headers.items() if k.lower() not in HOP}
    headers["X-Forwarded-For"] = ip
    headers["X-KoriSec-Site"] = site.get("site_id") or ""
    body = await request.body()
    try:
        async with httpx.AsyncClient(follow_redirects=False, timeout=20.0) as client:
            upstream = await client.request(request.method, url, headers=headers, content=body)
    except httpx.RequestError:
        _emit(site, request, ip, 502, {"decision": "origin_unreachable"})
        return JSONResponse({"detail": "origin unreachable"}, status_code=502)

    interesting = (
        upstream.status_code >= 400
        or authish
        or any(m in req_path.lower() for m in PROBE_MARKERS)
        or mode == "under_attack"
    )
    if interesting:
        _emit(site, request, ip, upstream.status_code, {"decision": "allow"})

    excluded = {"content-encoding", "transfer-encoding", "content-length", "connection"}
    out_headers = {k: v for k, v in upstream.headers.items() if k.lower() not in excluded}
    return Response(content=upstream.content, status_code=upstream.status_code, headers=out_headers)


def main() -> None:
    import uvicorn

    listen = os.getenv("KORISEC_WATCHER_LISTEN", "127.0.0.1:18090")
    host, port = listen.rsplit(":", 1)
    uvicorn.run("services.watcher.main:app", host=host, port=int(port), reload=False)


if __name__ == "__main__":
    main()
