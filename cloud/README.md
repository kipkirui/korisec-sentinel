# KoriSec Cloud (private commercial layer)

This directory is the **open-core boundary** for KoriSec Cloud: marketing site, auth flows, SOC dashboard, billing UI, and operator docs that ship to **korisec.com**. It is developed inside the engine monorepo for convenience, but **publishes as its own private repository** (`korisec-cloud`) that pins released engine images/charts.

The Apache 2.0 **engine** (agents, control plane core, Compose, Helm) stays public. Do **not** make the whole engine repo private.

## Layout

| Path | Purpose |
|------|---------|
| `saas/` | Static marketing + dashboard (`dev_server.py` on `:9091`) |
| `docs/` | Cloud-only operator guides (billing, deploy overlays) |
| `docker-compose.cloud.yml` | Compose overlay: commerce flags, CORS, Paystack, hosted LLM |
| `.env.example` | Example env for local Cloud stack |

## Local development

From the **engine repo root** (with control plane on `:18080`):

```bash
pip install -r requirements-dev.txt
cd cloud/saas
python dev_server.py
```

Open http://127.0.0.1:9091. API base defaults to `http://127.0.0.1:18080`.

Enable commerce routes on the control plane:

```bash
cd deploy/docker-compose
docker compose -f docker-compose.yml -f ../../cloud/docker-compose.cloud.yml up -d --build control-plane
```

Or set `KORISEC_CLOUD_COMMERCE=true` (implied when `KORISEC_CLOUD_MODE=true`).

## Publishing a private repo

```bash
python tools/cloud/export_private_repo.py --target ../korisec-cloud
```

That copies `cloud/` contents to the target, adds `ENGINE_VERSION` pin instructions, and leaves engine source behind. Wire CI in the private repo to:

1. Submodule or checkout `korisec` at tag `vX.Y.Z`
2. Build/deploy Cloud UI + run Compose with `docker-compose.cloud.yml`
3. Pull `ghcr.io/korisec/control-plane:vX.Y.Z` (or build from pinned engine)

See [docs/open-core-boundary.md](../docs/open-core-boundary.md) in the engine repo.

## Legacy shim

`saas/` at the engine repo root is a **compat shim** (redirects `dev_server.py`) until editors stop using the old path. **Source of truth:** `cloud/saas/`.