# Installation

KoriSec supports two deployment profiles (§17):

- **Docker Compose** — single node (Phase 0–1)
- **Kubernetes (Helm)** — HA, horizontal agents (Phase 4)

Self-hosted installs are **fully independent**: credentials are generated on your machine. No account on KoriSec Cloud is required.

## Docker Compose (recommended for eval)

```bash
cd deploy/docker-compose
cp .env.example .env
# Generate operator API key, JWT secret, and LLM router master key locally:
python ../../tools/bootstrap_secrets.py
# Optional: add OPENROUTER_API_KEY to .env for one-key LLM access
docker compose up -d
```

The control plane reads secrets from `deploy/docker-compose/.secrets/` via `*_FILE` environment variables (`KORISEC_API_KEY_FILE`, `KORISEC_JWT_SECRET_FILE`, `LLM_ROUTER_MASTER_KEY_FILE`).

### Credentials

| Secret | Purpose |
|--------|---------|
| `korisec_api_key` | Operator/automation Bearer token (`ksec_op_…`) — **your** control plane, not Cloud |
| `korisec_jwt_secret` | Signs dashboard login JWTs on **your** instance |
| `llm_router_master_key` | Encrypts LLM provider keys saved via the API |
| `OPENROUTER_API_KEY` (optional) | Single gateway key for many models; alternative to multiple vendor keys |

Create dashboard users with `POST /auth/signup` on your API, or set `KORISEC_BOOTSTRAP_ADMIN_EMAIL` and `KORISEC_BOOTSTRAP_ADMIN_PASSWORD` for a first admin.

CLI:

```bash
export KORISEC_API_BASE=http://localhost:8080
export KORISEC_API_KEY=$(cat deploy/docker-compose/.secrets/korisec_api_key)
python ../../tools/korisec-cli/korisec_cli.py status
```

Services:
| Container | Port | Role |
|-----------|------|------|
| korisec-postgres | 5432 | State, audit, campaigns |
| korisec-redis | 6379 | Event bus, rate counters |
| korisec-control-plane | 8080 | API, orchestrator |
| korisec-ingest | 8081 | Event intake |
| korisec-agent-worker | — | Agent role (AGENT_ROLE env) |
| korisec-ui | 80 | Dashboard |
| korisec-honeypot | 8082 | Quarantine app |

API (default): `http://localhost:8080` — on Windows, if 8080/80 are taken, set in `.env`:

```bash
KORISEC_CONTROL_PLANE_PORT=18080
KORISEC_INGEST_PORT=18081
KORISEC_UI_PORT=8088
```

Full SOC dashboard (KoriSec Cloud UI): clone the private **korisec-cloud** repo, then `cd saas && python dev_server.py` → `http://127.0.0.1:9091` (API at `http://127.0.0.1:18080`). Self-hosted operators use the engine UI on `:8088` by default. See [open-core-boundary.md](open-core-boundary.md).

Placeholder compose UI: `http://localhost:8088`.

Verify: `python tools/smoke_deploy.py`

## LLM: OpenRouter vs multiple keys

Set **either**:

- `OPENROUTER_API_KEY` in `.env` (recommended for quick setup), **or**
- Individual `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, …, **or**
- Connect providers in the dashboard (**AI models**), which calls `POST /llm/providers`.

The router tries the **gateway** (OpenRouter) first, then direct western/chinese/local providers per `korisec.yaml` failover.

## Kubernetes (Helm)

```bash
helm install korisec deploy/helm/korisec \
  --namespace korisec --create-namespace \
  -f values.yaml
```

See `deploy/helm/korisec/values.yaml` for all configurable options (§19.4).

## Configuration

Copy `korisec.yaml.example` to `korisec.yaml` and adjust repos, integrations,
policy paths, and model routes. Secrets (LLM keys, forge PATs, WAF tokens)
must come from Docker/Kubernetes secrets or an external vault — never committed
to git (§13.6, §19.4).

## Verification

```bash
curl http://localhost:8080/health
curl http://localhost:8080/ready
```