# KoriSec — AI cybersecurity that fights back

[![CI](https://github.com/kipkirui/korisec-sentinel/actions/workflows/ci.yml/badge.svg?branch=master)](https://github.com/kipkirui/korisec-sentinel/actions/workflows/ci.yml)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![Python](https://img.shields.io/badge/python-3.11+-blue.svg)](CONTRIBUTING.md)

Open-source, **self-hosted** multi-agent system that monitors, analyzes, and responds to automated and swarm-style attacks in real time—with you in control via **Fight Mode**. No vendor telemetry by default.

**Model:** connect AI providers (OpenRouter or direct APIs) and your git forges; agents correlate attacks, reason over code, draft patches, and execute policy-approved defenses.

| Profile | Description |
|---------|-------------|
| **Self-hosted (this repo)** | Apache 2.0 engine. Docker Compose or Helm. BYO models, keys, and infrastructure. |
| **KoriSec Cloud (hosted)** | Managed offering at [korisec.com](https://korisec.com) — separate product; UI and billing are **not** in this repository. |

Product and engineering details: [`project_plan.md`](project_plan.md). Architecture boundary (open core): [`docs/open-core-boundary.md`](docs/open-core-boundary.md).

## Features

- Multi-agent pipeline: sensors → analysis → policy / Fight Mode → block, deceive, patch, notify
- LLM router with capability tags, failover, and encrypted provider keys at rest
- Control plane HTTP API, audit log, kill switch, JSON Schema–validated events
- Docker Compose (single-node) and Helm chart (Kubernetes) assets
- Optional Go eBPF / log collectors under `sensors/`

## Quick start

**Prerequisites:** [Docker](https://docs.docker.com/get-docker/) with Compose, Python 3.11+ (for bootstrap and tests).

```bash
git clone https://github.com/kipkirui/korisec-sentinel.git
cd korisec-sentinel/deploy/docker-compose
cp .env.example .env
python3 ../../tools/bootstrap_secrets.py
# optional: set OPENROUTER_API_KEY in .env
docker compose up -d --build
python3 ../../tools/smoke_deploy.py
```

- Control plane: `http://localhost:18080` (override with `KORISEC_CONTROL_PLANE_PORT` in `.env`)
- Engine UI: `http://localhost:8088` (`KORISEC_UI_PORT`)

Full install, ports, and LLM setup: **[docs/install.md](docs/install.md)**.

## Documentation

| Doc | Topic |
|-----|--------|
| [docs/install.md](docs/install.md) | Compose, secrets, smoke test |
| [docs/configuration.md](docs/configuration.md) | `korisec.yaml` |
| [docs/security.md](docs/security.md) | Threat model, kill switch |
| [docs/api.md](docs/api.md) | Control plane API |
| [docs/agents.md](docs/agents.md) | Agent roles |
| [docs/hosted-llm.md](docs/hosted-llm.md) | LLM routing (self-host) |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Dev setup, tests, PRs |
| [SECURITY.md](SECURITY.md) | Vulnerability reporting |

Schemas: `schemas/` (Draft 2020-12, `$id` at korisec.com). OpenAPI: `/openapi.json` on a running control plane.

## Repository layout

```
├── LICENSE, NOTICE          # Apache 2.0
├── pkg/                     # core, bus, policy, audit, llm, auth
├── services/                # control-plane, ingest, ui
├── agents/                  # deployable workers
├── deploy/docker-compose/   # recommended eval stack
├── deploy/helm/korisec/     # Kubernetes
├── schemas/                 # canonical event/action models
├── tests/                   # unit, contract, e2e fixtures
├── tools/                   # cli, bootstrap, version bump
└── docs/
```

## Development

```bash
pip install -r requirements-dev.txt
pytest tests/    # see CONTRIBUTING.md for Postgres/Redis env
```

See **[CONTRIBUTING.md](CONTRIBUTING.md)** for branch workflow, code of conduct, and review expectations.

## Security

KoriSec is high-privilege automation. Read [docs/security.md](docs/security.md) and [§21](project_plan.md#21-threat-model--securing-korisec) before production. Report vulnerabilities via **[SECURITY.md](SECURITY.md)** (private disclosure).

## Roadmap

Phases 0–4 (foundations → sensing/blocking → code-aware defense → full swarm/red team → production K8s) are outlined in [project_plan.md](project_plan.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE). See [NOTICE](NOTICE) for copyright attribution.

**Trademark:** “KoriSec” and associated logos are trademarks of the project owners; Apache 2.0 does not grant trademark rights.

## Community

- [Code of Conduct](CODE_OF_CONDUCT.md)
- [Issues](https://github.com/kipkirui/korisec-sentinel/issues) · [Pull requests](https://github.com/kipkirui/korisec-sentinel/pulls)