# API Reference

The control plane HTTP API is the operator and automation boundary (§20).

Base URL (Compose example `.env`): `http://localhost:18080`. Paths below are relative to that origin (`/health`, `/campaigns`, …), not `/api/v1`.
Auth: `Authorization: Bearer <api_key>` for automation; JWT from `POST /auth/signup` or `POST /auth/login` for dashboard users.

## Health & metadata

| Method | Path | Description |
|--------|------|-------------|
| GET | `/health` | Liveness |
| GET | `/ready` | Dependencies (DB, bus) |
| GET | `/version` | Build version |
| GET | `/openapi.json` | OpenAPI spec |

## Protected sites

| Method | Path | Description |
|--------|------|-------------|
| GET | `/sites` | List tenant sites |
| POST | `/sites` | Attach a hostname and origin |
| GET | `/sites/{id}` | Site, recent watcher events, blocks |
| PATCH | `/sites/{id}` | Name, hostname, origin, mode, or `auto_escalate`. A hostname change requires DNS verification again |
| DELETE | `/sites/{id}` | Stop watching and remove the site |
| POST | `/sites/{id}/verify` | Check the DNS TXT ownership record |
| POST | `/sites/{id}/tls` | Issue a Let's Encrypt certificate when the hostname A-records to the origin |
| POST | `/sites/{id}/inventory` | Discover live subdomains on the verified zone. Unwatched names are findings; they are not attached automatically |
| GET/POST | `/repos` | List or connect GitHub repositories |
| POST | `/repos/github/oauth/start` | Start Login with GitHub for private repository access |
| GET | `/repos/github/oauth/callback` | Finish Login with GitHub and store repository access |
| POST | `/sites/{id}/probe` | Dashboard probe that opens a campaign |
| GET/PUT | `/alerts/settings` | Email, Slack, and webhook delivery |
| GET | `/alerts` | In-dashboard alert inbox |
| POST | `/actions/decide` | One-time signed Approve/Deny link |
| GET | `/sites/{id}/edge-policy` | Watcher policy (site token) |
| POST | `/events` | Watcher ingest (site token or automation key) |

A confirmed campaign tightens rate limits and challenge scope. If `auto_escalate` is on, a high-severity campaign raises `under_attack`. After a quiet window the site returns to its baseline mode.

Hosted HTTPS needs a certificate for the customer hostname. After TXT verification, point the hostname A record at 15.235.147.167 and the edge issues Let's Encrypt. Until that certificate exists, HTTP still reaches the watcher and HTTPS will not match the customer name. If the customer keeps Cloudflare on their zone, their certificate stays in front and the Cloudflare origin should be watch.korisec.com. The site origin URL is the customer's current app server. Lab names such as `*.local` skip public certificates.

The watcher covers the hostname that was attached. `example.com` does not automatically include `api.example.com`. After verification, scan the zone to list live subdomains. Attach each name that should be in path, or attach `*.example.com` to watch the zone suffix. Private GitHub repositories use Login with GitHub. After approval, pick the repositories KoriSec may read. GitLab and Gitea connect later.

## Event ingest (§20.3)

| Method | Path | Description |
|--------|------|-------------|
| POST | `/events` | Single RawEvent |
| POST | `/events/batch` | Batch of events (max 1000) |

Requires `automation` scope API key. Every event is validated against
`schemas/raw-event.json` before publishing (§21.7).

## Campaigns (§20.4)

| Method | Path | Description |
|--------|------|-------------|
| GET | `/campaigns` | List campaigns |
| GET | `/campaigns/{id}` | Full campaign + linked events |
| PATCH | `/campaigns/{id}` | Operator notes, status, ticket |
| GET | `/campaigns/{id}/timeline` | Audit + bus objects for replay |

## Defense actions (§20.5)

| Method | Path | Description |
|--------|------|-------------|
| GET | `/actions` | List actions (`?status=pending`) |
| GET | `/actions/{id}` | Action detail + result |
| POST | `/actions/{id}/approve` | Approve pending action |
| POST | `/actions/{id}/deny` | Deny pending action |
| POST | `/actions/{id}/rollback` | Rollback (when supported) |

## Policy & Fight Mode (§20.6)

| Method | Path | Description |
|--------|------|-------------|
| GET | `/policy` | Effective policy summary |
| PUT | `/policy/active` | Switch policy file set (admin) |
| GET | `/fight-mode` | Current state |
| POST | `/fight-mode` | Activate/deactivate Fight Mode |
| DELETE | `/fight-mode` | Return to normal policy |

## Agents & kill switch (§20.7)

| Method | Path | Description |
|--------|------|-------------|
| GET | `/agents` | Registered workers |
| POST | `/agents/register` | Register an agent |
| POST | `/agents/kill-switch` | Freeze autonomous actions (admin) |
| DELETE | `/agents/kill-switch` | Resume (admin) |
| GET | `/llm/providers` | Configured LLM providers (keys redacted) |
| POST | `/llm/providers` | Connect provider (admin; encrypted at rest) |
| DELETE | `/llm/providers/{id}` | Disconnect API-stored provider |
| GET | `/llm/routes` | Last N routing decisions |

## Code defense (Phase 2+, §20.8)

| Method | Path | Description |
|--------|------|-------------|
| POST | `/code/query` | CodeContext job → Sentinel |
| GET | `/code/context/{id}` | Retrieved context |
| GET | `/hypotheses` | List VulnerabilityHypothesis |
| GET | `/patches` | List PatchProposal |
| GET | `/patches/{id}` | Patch diff + PR URL + status |
| GET | `/deployments/{id}` | DeploymentStatus |

## Audit & tenants (§20.9)

| Method | Path | Description |
|--------|------|-------------|
| GET | `/audit` | Filter audit by correlation_id, agent, action |
| GET | `/audit/export` | NDJSON for SIEM |
| GET | `/tenants` | Phase 3 — list tenants |
| POST | `/tenants` | Phase 3 — create tenant |

## Real-time (§20.10)

| Transport | Path | Use |
|-----------|------|-----|
| SSE | `/stream/campaigns` | Campaign create/update |
| SSE | `/stream/actions` | Pending approvals |
| WebSocket | `/ws/v1` | Optional; same channels |

## Example: approve a pending block

```http
POST /api/v1/actions/550e8400-e29b-41d4-a716-446655440000/approve
Authorization: Bearer ksec_live_...
Content-Type: application/json

{
  "comment": "Confirmed OTP swarm; block ASN range per analyst recommendation"
}
```
