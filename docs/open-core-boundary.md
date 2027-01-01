# Open-core boundary (engine vs Cloud)

KoriSec uses an **open-core** split:

- **This repository** — Apache 2.0 **engine** (agents, control plane, Compose/Helm, schemas).
- **KoriSec Cloud** — hosted product (marketing site, full SOC dashboard, commercial billing deploy). **Not shipped in this tree.**

Self-hosted operators use the engine UI (`services/ui` via Compose) and the control plane API. Managed Cloud customers use [korisec.com](https://korisec.com).

## What is in this public engine repo

| Area | Paths |
|------|--------|
| Libraries | `pkg/` |
| Optional commerce stubs | `pkg/billing/` — HTTP routes only when `KORISEC_CLOUD_COMMERCE` / `KORISEC_CLOUD_MODE` is set |
| Services | `services/control-plane`, `ingest`, `ui` |
| Deploy | `deploy/docker-compose/docker-compose.yml`, Helm, Terraform references |
| Docs & schemas | `docs/`, `schemas/`, `playbooks/` |

**Default control plane:** no `/billing/*`, no hosted LLM metering APIs unless commerce env is enabled (`pkg/core/commerce.py`).

## What is not in this repo

Marketing pages, Cloud auth flows, billing UI, Paystack overlay compose files, and legacy `old-saas/` archives. Operators building Cloud production use an internal deploy repository pinned to engine release tags (`VERSION`, container images, Helm `appVersion`).

## CI guard

`python tools/cloud/prepare_public_engine.py --check` must exit **0** on the default branch (no `cloud/`, `saas/`, or `old-saas/` directories). Enforced by `.github/workflows/open-core-boundary.yml`.

## Version coupling

Engine releases are tagged `vX.Y.Z` from [VERSION](../VERSION). Cloud production pins those artifacts; see [docs/versioning.md](versioning.md).