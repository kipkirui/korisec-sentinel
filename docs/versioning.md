# KoriSec versioning — two-repo model (§19.4 release process)

KoriSec ships as two repositories. This document defines how versions flow
between them so the self-hosted OSS engine and the hosted SaaS control plane
stay in sync without forking core code.

## Repositories

| Repo | Visibility | What it contains |
|------|------------|------------------|
| `korisec` (this repo) | Public / OSS | Core engine: `pkg/`, `services/`, `sensors/`, `schemas/`, `deploy/helm/korisec/`, `tools/korisec-cli/`. Published as Docker images + Helm chart. |
| `korisec-cloud` | Private | Marketing + SOC dashboard (`cloud/saas/`), billing UI, Cloud compose overlay. Consumes `korisec` engine images/chart — does **not** copy agent/schema source. Export: `tools/cloud/export_private_repo.py`. |

## Single source of truth

`VERSION` at the repo root is the canonical version (SemVer, e.g. `0.1.0`).

Every artifact in `korisec` derives from `VERSION`:

- `pkg/core/__init__.py` — `__version__`
- `services/control-plane/main.py` — FastAPI `version`
- `services/ingest/main.py` — FastAPI `version`
- `deploy/helm/korisec/Chart.yaml` — `version` + `appVersion`
- `deploy/helm/korisec/values.yaml` — `global.imageTag` + per-component `imageTag`
- `tools/korisec-cli/pyproject.toml` — project `version`
- `cloud/saas/shared/js/version.js` — Cloud UI version label & cache-bust query on dashboard CSS
- `sensors/go_collector/go.mod` — Go module path (no SemVer field; Docker image tagged with `VERSION`)

## Bumping a release

From the `korisec` repo:

```bash
python tools/version/bump.py --patch   # 0.1.0 -> 0.1.1
python tools/version/bump.py --minor   # 0.1.0 -> 0.2.0
python tools/version/bump.py --major   # 0.1.0 -> 1.0.0
python tools/version/bump.py 0.2.1     # explicit version
```

The script rewrites every version reference above. Then:

1. `git commit -m "release vX.Y.Z"`
2. `git tag vX.Y.Z && git push --tags`
3. CI builds/pushes Docker images (`ghcr.io/korisec/*:X.Y.Z`) and publishes the Helm chart.

## Cloud consumes pinned versions

`korisec-cloud` does not import or copy `korisec` source. It declares a **pin**:

```yaml
# korisec-cloud deploy/values.customer.yaml
korisec:
  chartVersion: "0.1.0"        # Helm chart version
  imageTag: "0.1.0"            # all korisec container images
  registry: ghcr.io/korisec
```

When a new `korisec` release lands:

1. Bump `VERSION` in `korisec` (OSS repo).
2. In `korisec-cloud`, update the customer `imageTag`/`chartVersion` pin.
3. Run Cloud CI integration tests against a staging tenant using the pinned images.
4. Merge + deploy to prod customers.

If SaaS needs code that runs *inside* a core process (not just in front of it),
extract that shared library into a third repo both depend on — otherwise the two
repos will drift.

## What stays independent

- Cloud-specific marketing, dashboard, and billing UI live only in `korisec-cloud`.
- OSS self-hosted auth (`KORISEC_API_KEY` env var) lives only in `korisec`.
- Sensors (`go_collector`, `log_collector`) ship unchanged from OSS and enroll
  against whichever control plane they're configured with (`KORISEC_INGEST_BASE`).

## Compatibility policy

- `0.x.y` — breaking changes allowed in any component; pin exact versions in Cloud deploys.
- `1.0.0+` — SemVer: minor = backwards-compatible features, patch = bug fixes.
- Cloud should never run an unpinned or `latest` korisec image in production.
