# KoriSec — Defense Agentic Swarm

Open-source, self-hosted multi-agent system that continuously monitors,
analyzes, adapts, and responds to automated and swarm-style attacks in
real time. See [`project_plan.md`](project_plan.md) for the authoritative
product and engineering plan.

## What it is

KoriSec combines an always-on sensing layer, analysis/correlation agents,
a policy-driven orchestration layer ("Fight Mode"), action agents that can
block, deceive, patch, and deploy, and a continuous improvement/red-teaming
loop — all self-hosted, with no vendor telemetry by default.

## Repository layout (§19)

```
korisec/
├── LICENSE
├── README.md
├── project_plan.md
├── korisec.yaml.example
├── schemas/              # canonical JSON Schema ($id → korisec.com)
├── docs/                 # user docs (mirrored to korisec.com)
├── deploy/
│   ├── docker-compose/   # Phase 0–1 single-node stack
│   ├── helm/korisec/     # Phase 4 Kubernetes
│   └── terraform/        # optional reference modules (BYO cloud)
├── pkg/                  # shared libraries (core, bus, memory, policy, audit, llm, authn)
├── services/             # control-plane, ingest, ui
├── agents/               # one deployable worker per role
├── integrations/         # plugins (WAF, IdP, forge, notify)
├── sensors/              # optional Go/Rust collectors
├── playbooks/            # bundled detection/response YAML
├── tests/                # contract, e2e, redteam-fixtures
├── tools/                # korisec-cli, schema-publish
└── .github/workflows/    # CI, image build, security scan
```

## Quick start (Phase 0–1, Docker Compose)

```bash
cd deploy/docker-compose
cp .env.example .env
# edit .env with your secrets and LLM provider keys
docker compose up -d
```

This brings up Postgres, Redis, the control plane, ingest API, an optional
LLM router, the agent worker, UI, and honeypot. See
[§19.3](project_plan.md#193-runtime-processes-docker-compose-v1) for the
container map and [§20](project_plan.md#20-control-plane-api-surface) for
the control plane API.

## Configuration

Copy `korisec.yaml.example` to `korisec.yaml` and adjust repos to protect,
integrations enabled, policy paths, and model routes. Secrets (LLM keys,
forge PATs, WAF tokens) should be provided via Docker/Kubernetes secrets or
an external vault — never committed to git.

## Schemas

All event/action objects live under `schemas/` as JSON Schema Draft
2020-12 files, versioned and synced to `korisec.com/schemas/`. Validate bus
messages against these schemas at the ingress boundary (Phase 0 gate,
[§21.7](project_plan.md#217-security-acceptance-criteria-per-phase)).

## Phased roadmap

- **Phase 0** — Foundations: monorepo, CI, license, agent skeleton, LLM router v1, policy engine v1, Docker Compose install.
- **Phase 1** — MVP sensing + blocking: survive Christmas-style OTP/VPN/proxy waves.
- **Phase 2** — Code-aware defense: Sentinel → Hypothesis → Patcher → deploy in <1 hour.
- **Phase 3** — Full swarm + red team.
- **Phase 4** — Production hardening: Kubernetes operator + Helm, air-gapped mode, external audit.

## Security

KoriSec is a high-privilege automation system. Review the threat model,
guardrails, and kill-switch procedure in
[§21](project_plan.md#21-threat-model--securing-korisec) before production
use. Do not commit secrets to this repository.

## License

Apache 2.0 — see [LICENSE](LICENSE).
