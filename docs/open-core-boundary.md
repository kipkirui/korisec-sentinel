# Open-core boundary (engine vs Cloud)

KoriSec follows a **Postiz-style** split: the defense engine is **public** (Apache 2.0); the hosted product UI and commercial control-plane deploy live in a **private** repository.

## Public engine (this repository)

| Include | Paths |
|---------|--------|
| Core libraries | `pkg/` |
| Commerce stubs | `pkg/billing/` — routes disabled unless `KORISEC_CLOUD_COMMERCE` / `KORISEC_CLOUD_MODE` |
| Services | `services/control-plane`, `ingest`, `ui` (minimal operator dashboard) |
| Agents & deploy | `agents/`, `deploy/docker-compose/docker-compose.yml`, Helm, Terraform |
| Docs & schemas | `docs/`, `schemas/`, `playbooks/` |

**Default control plane:** no `/billing/*`, no hosted LLM metering HTTP API unless commerce env is enabled. See `pkg/core/commerce.py`.

## Private Cloud

| Repo | URL |
|------|-----|
| **korisec-cloud** | https://github.com/kipkirui/korisec-cloud (private) |

Contains marketing + SOC dashboard (`saas/`), `docker-compose.cloud.yml`, billing operator docs, and Cloud deploy assets.

Engine releases are **pinned** via `ENGINE_PIN.md` in the Cloud repo (`VERSION` / image tag / Helm `appVersion`).

## Operator workflows

| Task | Where |
|------|--------|
| Self-host engine | This repo + `deploy/docker-compose` |
| Cloud UI dev | Clone **korisec-cloud**, `cd saas && python dev_server.py` |
| Commerce API | Control plane with Cloud compose overlay from **korisec-cloud** |
| Version bump (Cloud UI) | Run bump in Cloud repo or update `saas/shared/js/version.js` on release |

## CI guard

`python tools/cloud/prepare_public_engine.py --check` must exit **0** on `main` (no `cloud/`, `saas/`, or `old-saas/` paths in this repo). Enforced by `.github/workflows/open-core-boundary.yml`.