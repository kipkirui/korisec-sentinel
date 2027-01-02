"""Event ingest routes (§20.3).

Sensors, the edge watcher, and integrations POST RawEvent objects. Site
watcher tokens are accepted in addition to automation API keys. After an
event is stored, the correlator opens or updates a campaign.
"""

from __future__ import annotations

from typing import Any, List, Optional
from uuid import uuid4

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPAuthorizationCredentials

from deps import get_bus, get_store, get_audit
from api.auth_deps import bearer_scheme, _resolve
from api import actions as actions_api
from pkg.core.bus import Event
from pkg.core.identifiers import now_iso
from pkg.core.models import RawEvent
from pkg.core.validation import SchemaError
from pkg.bus import publish_validated
from pkg.detect.correlate import correlate_event
from pkg.sites.store import get_site_store

router = APIRouter()


def _audit_event(
    audit,
    event: RawEvent,
    result: str,
    details: Optional[dict[str, Any]] = None,
) -> None:
    """Write an ingested event to the audit store."""
    from pkg.core.identifiers import new_uuid
    from pkg.audit.writer import AuditEntry

    audit.write(
        AuditEntry(
            id=new_uuid(),
            timestamp=now_iso(),
            actor=event.source_agent,
            action="event.ingest",
            target=event.id,
            result=result,
            correlation_id=event.correlation_id,
            details={
                "event_type": event.event_type,
                "endpoint": event.normalized.endpoint,
                **(details or {}),
            },
        )
    )


async def require_ingest_principal(
    credentials: Optional[HTTPAuthorizationCredentials] = Depends(bearer_scheme),
):
    api_key, user = _resolve(credentials)
    if api_key is not None and api_key.has_scope("automation"):
        return {"kind": "automation", "api_key": api_key, "user": user, "site": None}
    token = None
    if credentials is not None and credentials.scheme.lower() == "bearer":
        token = credentials.credentials
    site = get_site_store().lookup_token(token or "")
    if site is not None:
        return {"kind": "site", "api_key": None, "user": None, "site": site}
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="missing or invalid Authorization header",
        headers={"WWW-Authenticate": "Bearer"},
    )


def _accept_event(body: dict[str, Any], bus, store, audit, principal: dict[str, Any]) -> tuple[RawEvent, str]:
    site = principal.get("site")
    if site:
        body = dict(body)
        body["tenant_id"] = site["tenant_id"]
        normalized = dict(body.get("normalized") or {})
        normalized["site_id"] = site["site_id"]
        normalized.setdefault("hostname", site["hostname"])
        body["normalized"] = normalized
        raw = dict(body.get("raw") or {})
        raw["site_id"] = site["site_id"]
        body["raw"] = raw
    try:
        event = RawEvent(**body)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"invalid RawEvent: {exc}") from exc

    bus_event = Event(
        topic="raw.events",
        payload=event.model_dump(mode="json", exclude_none=True),
    )
    try:
        msg_id = publish_validated(bus, bus_event)
    except SchemaError as exc:
        _audit_event(audit, event, "rejected", {"reason": str(exc)})
        raise HTTPException(status_code=422, detail=str(exc)) from exc

    store.append_event(event)
    _audit_event(audit, event, "accepted", {"message_id": msg_id})
    try:
        result = correlate_event(
            event.model_dump(mode="json", exclude_none=True),
            store=store,
            sites=get_site_store(),
            remember_action=actions_api.remember_action,
        )
        if result:
            from pkg.alerts.notify import notify_campaign, notify_pending_action

            if result.get("campaign"):
                notify_campaign(result["campaign"])
            for action in result.get("actions") or []:
                notify_pending_action(action)
    except Exception:
        pass
    site_id = None
    if site:
        site_id = site["site_id"]
    else:
        site_id = (event.normalized.model_dump() if hasattr(event.normalized, "model_dump") else {}).get("site_id")
        if not site_id:
            site_id = (event.raw or {}).get("site_id")
    if site_id:
        try:
            get_site_store().heartbeat(str(site_id), "online")
        except Exception:
            pass
    return event, msg_id


@router.post("", status_code=status.HTTP_202_ACCEPTED)
async def ingest_event(
    body: dict[str, Any],
    bus=Depends(get_bus),
    store=Depends(get_store),
    audit=Depends(get_audit),
    principal=Depends(require_ingest_principal),
):
    event, msg_id = _accept_event(body, bus, store, audit, principal)
    return {"accepted": True, "message_id": msg_id, "event_id": event.id}


@router.post("/batch", status_code=status.HTTP_202_ACCEPTED)
async def ingest_batch(
    body: List[dict[str, Any]],
    bus=Depends(get_bus),
    store=Depends(get_store),
    audit=Depends(get_audit),
    principal=Depends(require_ingest_principal),
):
    if len(body) > 1000:
        raise HTTPException(status_code=400, detail="batch exceeds max size (1000)")

    accepted: list[dict[str, str]] = []
    for raw in body:
        event, msg_id = _accept_event(raw, bus, store, audit, principal)
        accepted.append({"event_id": event.id, "message_id": msg_id})

    return {"accepted": len(accepted), "events": accepted}


async def ingest_normalized_batch(
    rows: list[dict[str, Any]],
    *,
    tenant_id: str,
    site: dict[str, Any],
    source_agent: str,
) -> dict[str, Any]:
    bus = get_bus()
    store = get_store()
    audit = get_audit()
    principal = {"kind": "site", "site": site}
    correlation_id = str(uuid4())
    accepted = []
    campaign = None
    for row in rows:
        body = {
            "id": str(uuid4()),
            "timestamp": now_iso(),
            "source_agent": source_agent,
            "correlation_id": correlation_id,
            "tenant_id": tenant_id,
            "event_type": "AuthAttempt" if "login" in row["endpoint"] or "otp" in row["endpoint"] else "EndpointProbe",
            "normalized": {
                **row,
                "timestamp_observed": now_iso(),
                "site_id": site["site_id"],
                "hostname": site["hostname"],
            },
            "raw": {"site_id": site["site_id"], "probe": True},
        }
        event, msg_id = _accept_event(body, bus, store, audit, principal)
        accepted.append({"event_id": event.id, "message_id": msg_id})
    campaigns = [
        c.model_dump(mode="json", exclude_none=True)
        for c in store.list_active()
        if c.tenant_id == tenant_id
    ]
    if campaigns:
        campaign = campaigns[0]
    return {"accepted": len(accepted), "campaign": campaign, "site_id": site["site_id"]}
