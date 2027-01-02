"""Correlate recent RawEvents into campaigns and edge response actions.

This is the Cloud control-plane correlator. Watcher events do not wait for a
separate analyst process: ingest immediately updates campaigns the dashboard
reads, then publishes Cloudflare-style edge responses (rate limit, challenge,
block) for the watcher to enforce.
"""

from __future__ import annotations

from typing import Any, Optional

from pkg.core.identifiers import new_uuid, now_iso
from pkg.core.models import (
    AttackCampaign,
    CampaignStatus,
    DefenseAction,
    DefenseActionStatus,
    DefenseActionType,
    Severity,
)
from pkg.detect.cloudflare import block_ip, set_security_level
from pkg.sites.store import SiteStore

LOOPBACK = {"127.0.0.1", "::1", "0.0.0.0", "localhost"}

AUTH_MARKERS = ("otp", "verify", "auth", "login", "password", "session")
PROBE_MARKERS = ("/.env", "/.git", "/wp-admin", "/admin", "/phpmyadmin", "/config", "/actuator")


def correlate_event(
    event: dict[str, Any],
    *,
    store,
    sites: SiteStore,
    remember_action=None,
) -> Optional[dict[str, Any]]:
    tenant_id = event.get("tenant_id")
    if not tenant_id:
        return None
    normalized = event.get("normalized") or {}
    site_id = normalized.get("site_id") or (event.get("raw") or {}).get("site_id")
    recent = sites.recent_events(tenant_id=tenant_id, site_id=site_id, minutes=5, limit=300)
    site = sites.get_site(site_id) if site_id else None
    mode = (site or {}).get("mode") or "protect"
    threshold = 2 if mode == "under_attack" else 3
    if len(recent) < threshold:
        return None

    tactics = _tactics(recent)
    ips = {((e.get("normalized") or {}).get("ip")) for e in recent}
    ips.discard(None)
    endpoints = sorted(
        {
            (e.get("normalized") or {}).get("endpoint")
            for e in recent
            if (e.get("normalized") or {}).get("endpoint")
        }
    )
    severity = _severity(tactics, ips, mode)
    correlation_id = event.get("correlation_id") or new_uuid()

    if site_id:
        sites.update_site(site_id, last_attack_at=now_iso())
        site = sites.get_site(site_id) or site

    existing = _active_campaign(store, tenant_id, site_id, correlation_id)
    if existing:
        existing.last_seen = now_iso()
        existing.tactics = sorted(set((existing.tactics or []) + tactics))
        existing.severity = severity
        existing.summary = _summary(tactics, ips, endpoints, site)
        existing.indicators = {
            "unique_ips": len(ips),
            "total_attempts": len(recent),
            "targeted_endpoints": endpoints,
            "site_id": site_id,
            "hostname": (site or {}).get("hostname"),
        }
        existing.related_event_ids = [e.get("id") for e in recent if e.get("id")][:50]
        existing.human_approval_required = severity == Severity.critical
        store.save(existing)
        campaign = existing
    else:
        campaign = AttackCampaign(
            source_agent="correlator",
            tenant_id=tenant_id,
            correlation_id=correlation_id,
            status=CampaignStatus.active,
            severity=severity,
            confidence=0.86,
            tactics=tactics,
            first_seen=now_iso(),
            last_seen=now_iso(),
            summary=_summary(tactics, ips, endpoints, site),
            indicators={
                "unique_ips": len(ips),
                "total_attempts": len(recent),
                "targeted_endpoints": endpoints,
                "site_id": site_id,
                "hostname": (site or {}).get("hostname"),
            },
            related_event_ids=[e.get("id") for e in recent if e.get("id")][:50],
            human_approval_required=severity == Severity.critical,
        )
        store.save(campaign)

    site = _apply_edge_response(sites, site, campaign, tactics, ips, mode)
    mode = (site or {}).get("mode") or mode
    actions = _response_actions(campaign, site, mode, ips)
    created = []
    existing_keys = set()
    try:
        for row in sites.list_actions(tenant_id, limit=200):
            if row.get("campaign_id") != campaign.campaign_id:
                continue
            params = row.get("parameters") or {}
            existing_keys.add((row.get("action_type"), params.get("endpoint"), params.get("ip"), params.get("rule")))
    except Exception:
        existing_keys = set()
    for action in actions:
        params = action.parameters or {}
        key = (action.action_type.value if hasattr(action.action_type, "value") else action.action_type, params.get("endpoint"), params.get("ip"), params.get("rule"))
        if key in existing_keys:
            continue
        store.record_action(action)
        payload = action.model_dump(mode="json", exclude_none=True)
        payload["status"] = action.status
        if remember_action:
            remember_action(payload)
        created.append(payload)
        if (
            action.action_type == DefenseActionType.ip_block
            and action.status == DefenseActionStatus.approved
            and site_id
        ):
            ip = (action.parameters or {}).get("ip")
            if ip and ip not in LOOPBACK:
                sites.add_block(site_id, ip, reason=campaign.summary or "campaign block")
                _sync_cloudflare_block(site, ip)

    return {
        "campaign": campaign.model_dump(mode="json", exclude_none=True),
        "actions": created,
    }


def _active_campaign(store, tenant_id: str, site_id: Optional[str], correlation_id: str):
    for campaign in store.list_active():
        if campaign.tenant_id != tenant_id:
            continue
        indicators = campaign.indicators or {}
        if site_id and indicators.get("site_id") == site_id:
            return campaign
        if campaign.correlation_id == correlation_id:
            return campaign
    return None


def _tactics(events: list[dict[str, Any]]) -> list[str]:
    tactics: list[str] = []
    ips = set()
    endpoints = set()
    auth_fail = 0
    probes = 0
    rate_hits = 0
    scanner_ua = 0
    for event in events:
        norm = event.get("normalized") or {}
        ep = str(norm.get("endpoint") or "").lower()
        if ep:
            endpoints.add(ep)
        ip = norm.get("ip")
        if ip:
            ips.add(ip)
        et = event.get("event_type")
        if et == "AuthAttempt" and norm.get("success") is False:
            auth_fail += 1
        if et == "EndpointProbe" or any(m in ep for m in PROBE_MARKERS):
            probes += 1
        if et == "RateLimitHit" or norm.get("status_code") == 429:
            rate_hits += 1
        ua = str(norm.get("user_agent") or "").lower()
        if any(x in ua for x in ("sqlmap", "nikto", "nmap", "masscan", "zgrab")):
            scanner_ua += 1
        if any(m in ep for m in AUTH_MARKERS) and "otp_guessing" not in tactics:
            tactics.append("otp_guessing")
    if auth_fail >= 3:
        tactics.append("auth_burst")
    if probes:
        tactics.append("endpoint_probing")
    if rate_hits:
        tactics.append("rate_limit_evasion")
    if scanner_ua:
        tactics.append("automated_scanner")
    if len(ips) > 5:
        tactics.append("distributed_ips")
    if len(endpoints) > 1:
        tactics.append("endpoint_probing")
    # unique preserve order
    seen = set()
    out = []
    for item in tactics:
        if item not in seen:
            seen.add(item)
            out.append(item)
    return out or ["anomalous_traffic"]


def _severity(tactics: list[str], ips: set, mode: str) -> Severity:
    if mode == "under_attack" and ("auth_burst" in tactics or "endpoint_probing" in tactics):
        return Severity.critical
    if "automated_scanner" in tactics and "endpoint_probing" in tactics:
        return Severity.high
    if "auth_burst" in tactics or len(ips) > 5:
        return Severity.high
    if "otp_guessing" in tactics or "endpoint_probing" in tactics:
        return Severity.medium
    return Severity.low


def _summary(tactics: list[str], ips: set, endpoints: list, site: Optional[dict]) -> str:
    host = (site or {}).get("hostname") or "protected site"
    tactic = " + ".join(tactics) if tactics else "anomalous traffic"
    return f"{tactic} across {len(ips)} IP(s) targeting {host} ({len(endpoints)} endpoint(s))"


def _should_escalate(campaign: AttackCampaign, tactics: list[str], ips: set, site: Optional[dict]) -> bool:
    if not site or not site.get("auto_escalate", True):
        return False
    if (site.get("mode") or "protect") != "protect":
        return False
    severity = campaign.severity.value if hasattr(campaign.severity, "value") else campaign.severity
    if severity in ("high", "critical", Severity.high, Severity.critical):
        return True
    attempts = int((campaign.indicators or {}).get("total_attempts") or 0)
    return "automated_scanner" in tactics or len(ips) >= 8 or attempts >= 20


def _apply_edge_response(
    sites: SiteStore,
    site: Optional[dict],
    campaign: AttackCampaign,
    tactics: list[str],
    ips: set,
    mode: str,
) -> Optional[dict]:
    if not site or mode == "observe":
        return site
    site_id = site["site_id"]
    under_attack = mode == "under_attack" or _should_escalate(campaign, tactics, ips, site)
    fields: dict[str, Any] = {
        "rate_limit_per_min": 20 if under_attack else 30,
        "auth_rate_limit_per_min": 5 if under_attack else 8,
        "challenge_scope": "all" if under_attack else "html",
        "last_attack_at": now_iso(),
    }
    if under_attack and (site.get("mode") or "protect") == "protect":
        fields["baseline_mode"] = site.get("baseline_mode") or "protect"
        fields["mode"] = "under_attack"
        fields["auto_escalated"] = True
    updated = sites.update_site(site_id, **fields) or site
    _sync_cloudflare_mode(updated)
    return updated


def _sync_cloudflare_mode(site: Optional[dict]) -> None:
    if not site or not site.get("cloudflare_connected"):
        return
    token = site.get("cloudflare_token")
    zone = site.get("cloudflare_zone_id")
    if not token or not zone:
        return
    level = {
        "observe": "essentially_off",
        "protect": "medium",
        "under_attack": "under_attack",
    }.get(site.get("mode") or "protect", "medium")
    try:
        set_security_level(token, zone, level)
    except Exception:
        pass


def _sync_cloudflare_block(site: Optional[dict], ip: str) -> None:
    if not site or not site.get("cloudflare_connected"):
        return
    token = site.get("cloudflare_token")
    zone = site.get("cloudflare_zone_id")
    if not token or not zone:
        return
    try:
        block_ip(token, zone, ip)
    except Exception:
        pass


def _response_actions(campaign: AttackCampaign, site: Optional[dict], mode: str, ips: set) -> list[DefenseAction]:
    if mode == "observe":
        return []
    actions: list[DefenseAction] = []
    site_id = (site or {}).get("site_id")
    endpoints = (campaign.indicators or {}).get("targeted_endpoints") or []
    # Rate-limit noisy auth / probe paths automatically, like a CF rate rule.
    for endpoint in endpoints[:4]:
        actions.append(
            DefenseAction(
                source_agent="correlator",
                tenant_id=campaign.tenant_id,
                correlation_id=campaign.correlation_id,
                campaign_id=campaign.campaign_id,
                action_type=DefenseActionType.rate_limit_update,
                parameters={
                    "endpoint": endpoint,
                    "limit": "5/min" if mode == "under_attack" else "10/min",
                    "site_id": site_id,
                },
                status=DefenseActionStatus.approved,
                requires_human_approval=False,
            )
        )
    if mode in ("protect", "under_attack"):
        actions.append(
            DefenseAction(
                source_agent="correlator",
                tenant_id=campaign.tenant_id,
                correlation_id=campaign.correlation_id,
                campaign_id=campaign.campaign_id,
                action_type=DefenseActionType.waf_rule,
                parameters={
                    "rule": "challenge",
                    "site_id": site_id,
                    "scope": "html",
                    "mode": mode,
                },
                status=DefenseActionStatus.approved,
                requires_human_approval=False,
            )
        )
    # IP blocks stay approval-gated unless the site is already under attack.
    top_ips = [ip for ip in ips if ip and ip not in LOOPBACK][:3]
    for ip in top_ips:
        auto = mode == "under_attack"
        actions.append(
            DefenseAction(
                source_agent="correlator",
                tenant_id=campaign.tenant_id,
                correlation_id=campaign.correlation_id,
                campaign_id=campaign.campaign_id,
                action_type=DefenseActionType.ip_block,
                parameters={"ip": ip, "site_id": site_id},
                status=DefenseActionStatus.approved if auto else DefenseActionStatus.pending,
                requires_human_approval=not auto,
            )
        )
    return actions
