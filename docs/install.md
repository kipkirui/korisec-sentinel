# Installation

KoriSec supports two deployment profiles (§17):

- **Docker Compose** — single node (recommended first install)
- **Kubernetes (Helm)** — clustered installs

Self-hosted installs are **fully independent**: credentials are generated on your machine. No account on KoriSec Cloud is required.

## Requirements

- Docker 24+ with Compose v2
- Python 3.11+ (bootstrap and smoke test)
- Git
- 4 GB RAM minimum (8 GB+ with local LLMs)

## Docker Compose

```bash
git clone https://github.com/kipkirui/korisec-sentinel.git
cd korisec-sentinel/deploy/docker-compose
cp .env.example .env
python3 ../../tools/bootstrap_secrets.py
# Optional: add OPENROUTER_API_KEY to .env for one-key LLM access
docker compose up -d --build
python3 ../../tools/smoke_deploy.py
```

`bootstrap_secrets.py` creates `deploy/docker-compose/.secrets/` and writes the matching Postgres password into `.env`. The control plane reads secrets from those files via `*_FILE` environment variables (`KORISEC_API_KEY_FILE`, `KORISEC_JWT_SECRET_FILE`, `LLM_ROUTER_MASTER_KEY_FILE`).

### Credentials

| Secret | Purpose |
|--------|---------|
| `korisec_api_key` | Operator/automation Bearer token (`ksec_op_…`) — **your** control plane, not Cloud |
| `korisec_jwt_secret` | Signs dashboard login JWTs on **your** instance |
| `llm_router_master_key` | Encrypts LLM provider keys saved via the API |
| `korisec_postgres_password` | Database password (also synced into `.env`) |
| `OPENROUTER_API_KEY` (optional) | Single gateway key for many models; alternative to multiple vendor keys |

On self-host, `POST /auth/signup` returns an `access_token` immediately (no mailbox). You can also set `KORISEC_BOOTSTRAP_ADMIN_EMAIL` and `KORISEC_BOOTSTRAP_ADMIN_PASSWORD` in `.env` before the first start.

CLI:

```bash
export KORISEC_API_BASE=http://localhost:18080
export KORISEC_API_KEY=$(cat deploy/docker-compose/.secrets/korisec_api_key)
python tools/korisec-cli/korisec_cli.py status
```

### Services and ports

`.env.example` publishes:

| Container | Host port | Role |
|-----------|-----------|------|
| korisec-postgres | (internal) | State, audit, campaigns |
| korisec-redis | (internal) | Event bus, rate counters |
| korisec-control-plane | 18080 | API, orchestrator |
| korisec-ingest | 18081 | Event intake |
| korisec-agent-worker | — | Agent role (`AGENT_ROLE`) |
| korisec-ui | 8088 | Engine dashboard + API proxy |

If a port is taken, edit `KORISEC_CONTROL_PLANE_PORT`, `KORISEC_INGEST_PORT`, and `KORISEC_UI_PORT` in `.env`.

**Self-hosted dashboard:** `http://localhost:8088`. The UI proxies `/health`, campaigns, policy, and streams to the control plane and attaches the local operator key for mutating calls. The full marketing site and Cloud SOC UI ship with [KoriSec Cloud](https://korisec.com) only — not this repository. See [open-core-boundary.md](open-core-boundary.md).

Keep the UI and API off the public internet unless you put them behind your own reverse proxy and access control.

Verify:

```bash
curl http://localhost:18080/health
curl http://localhost:18080/ready
curl http://localhost:8088/health
python3 tools/smoke_deploy.py
```

## LLM: OpenRouter vs multiple keys

Set **either**:

- `OPENROUTER_API_KEY` in `.env` (recommended for quick setup), **or**
- Individual `OPENAI_API_KEY`, `ANTHROPIC_API_KEY`, …, **or**
- `OLLAMA_BASE_URL` for a local model server, **or**
- Register providers later with `POST /llm/providers` using the operator key.

Restart Compose after changing `.env`. The router tries the **gateway** (OpenRouter) first, then direct western/chinese/local providers per `korisec.yaml` failover.

## Operations

```bash
docker compose ps
docker compose logs -f control-plane
docker compose down        # keep volumes
docker compose down -v     # wipe local state
git pull && docker compose up -d --build
```

## Kubernetes (Helm)

```bash
helm install korisec deploy/helm/korisec \
  --namespace korisec --create-namespace \
  -f values.yaml
```

See `deploy/helm/korisec/values.yaml` for configurable options (§19.4). Compose remains the supported first install.

## Configuration

Copy `korisec.yaml.example` to `korisec.yaml` and adjust repos, integrations,
policy paths, and model routes. Secrets (LLM keys, forge PATs, WAF tokens)
must come from Docker/Kubernetes secrets or an external vault — never committed
to git (§13.6, §19.4).

## Troubleshooting

- **Secret file missing:** rerun `python3 ../../tools/bootstrap_secrets.py` from `deploy/docker-compose`.
- **Port already allocated:** change the three `KORISEC_*_PORT` values and recreate the stack.
- **Control plane exits immediately:** `docker compose logs control-plane`. Compose profiles enforce generated secrets.
- **Smoke test connection refused:** wait until `docker compose ps` shows the control plane running, then confirm ports in `.env`.
