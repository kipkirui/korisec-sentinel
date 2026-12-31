# Open-core boundary (engine vs Cloud)

KoriSec follows a **Postiz-style** split: the defense engine is **public** (Apache 2.0); the hosted product UI and commercial control-plane features live in a **private** Cloud repo.

## Public engine (this repository when published to OSS)

| Include | Paths |
|---------|--------|
| Core libraries | `pkg/` except cloud-only docs |
| Commerce stubs | `pkg/billing/` — catalog + client code (routes disabled unless env enables commerce) |
| Services | `services/control-plane`, `ingest`, `ui` (minimal operator dashboard) |
| Agents & deploy | `agents/`, `deploy/docker-compose/docker-compose.yml`, Helm, Terraform |
| Docs & schemas | `docs/` (self-host), `schemas/`, `playbooks/` |
| Tests & CI | `tests/`, `.github/workflows/` |

**Default control plane:** no `/billing/*`, no hosted LLM metering HTTP API unless `KORISEC_CLOUD_COMMERCE=true` (or `KORISEC_CLOUD_MODE=true`). See `pkg/core/commerce.py`.

## Private Cloud (`cloud/` → `korisec-cloud` repo)

| Include | Paths |
|---------|--------|
| Marketing & SOC UI | `cloud/saas/` |
| Cloud operator docs | `cloud/docs/` |
| Compose overlay | `cloud/docker-compose.cloud.yml`, `cloud/.env.example` |
| Legacy reference | `old-saas/` (archive; not shipped) |

The private repo **pins** engine releases (`VERSION` / image tag / Helm `appVersion`) and does not fork agent or schema source.

## Monorepo development (current `v2` workspace)

Both trees live together for velocity. **Source of truth for UI:** `cloud/saas/`. Root `saas/` is a thin shim for old paths.

Export a standalone private repo:

```bash
python tools/cloud/export_private_repo.py --target ../korisec-cloud
```

Prepare a public-only engine tree (drops `cloud/` and `saas/`):

```bash
python tools/cloud/prepare_public_engine.py --check
```

## Docker images

| Image | Built from | Includes |
|-------|------------|----------|
| `ghcr.io/korisec/control-plane` | Public engine | Core API; commerce off by default |
| Cloud deploy bundle | Private repo + pinned engine image | UI static assets, env, Paystack, hosted LLM keys |

## Environment flags

| Variable | Self-host default | Cloud |
|----------|-------------------|--------|
| `KORISEC_CLOUD_COMMERCE` | `false` | `true` |
| `KORISEC_CLOUD_MODE` | `false` | `true` |
| `KORISEC_CORS_ORIGINS` | engine UI (`:8088`) | dashboard (`:9091`, production domains) |