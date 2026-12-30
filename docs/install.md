# Installation

KoriSec supports two deployment profiles (§17):

- **Docker Compose** — single node (Phase 0–1)
- **Kubernetes (Helm)** — HA, horizontal agents (Phase 4)

## Docker Compose (recommended for eval)

```bash
cd deploy/docker-compose
cp .env.example .env
# Fill in KORISEC_API_KEY, KORISEC_POSTGRES_PASSWORD, LLM provider keys
docker compose up -d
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

The UI is at `http://localhost:80`; the API at `http://localhost:8080`.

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
