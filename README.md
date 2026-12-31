# KoriSec — AI cybersecurity that fights back

The **Postiz of cybersecurity**: instead of connecting social media platforms, you connect AI models. Instead of scheduling posts, KoriSec continuously scans your repositories, detects attacks in real time, and auto-remediates threats — with you in control via Fight Mode.

Open-source, self-hosted multi-agent system that continuously monitors, analyzes, adapts, and responds to automated and swarm-style attacks in real time. See [`project_plan.md`](project_plan.md) for the authoritative product and engineering plan.

## What it is

KoriSec combines an always-on sensing layer, analysis/correlation agents, a policy-driven orchestration layer ("Fight Mode"), action agents that can block, deceive, patch, and deploy, and a continuous improvement/red-teaming loop — all self-hosted, with no vendor telemetry by default.

**Core model:** connect AI models (OpenRouter gateway, or direct OpenAI/Anthropic/Ollama/Qwen/DeepSeek/Gemini…) to your repositories (GitHub, GitLab, Gitea). Agents read your code during active attacks, find the vulnerability being probed, draft patches with tests, and deploy — detect → analyze → code fix → deploy in one loop.

## Deployment: hosted cloud or open-source self-hosted

| Profile | Description |
|---------|-------------|
| **KoriSec Cloud (hosted)** | Managed control plane + dashboard. From $49/mo. Zero ops. |
| **Self-hosted (open source)** | Apache 2.0. One-command Docker Compose install. Bring your own models, keys, and logs. Air-gapped / local-model mode available. |

## Open-core split

The **engine** (this repo, Apache 2.0) is separate from **KoriSec Cloud** (private): marketing, dashboard, billing UI, and commerce-enabled control-plane deploy. Cloud sources live under [`cloud/`](cloud/README.md); boundary details in [`docs/open-core-boundary.md`](docs/open-core-boundary.md).

## Repository layout (§19)

```
korisec/
├── LICENSE
├── README.md
├── project_plan.md
├── korisec.yaml.example
├── cloud/                # private commercial layer (export → korisec-cloud repo)
├── schemas/              # canonical JSON Schema ($id → korisec.com)
├── docs/                 # self-host docs (mirrored selectively to korisec.com)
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

**Self-hosted** (no Cloud account; secrets generated locally):
```bash
cd deploy/docker-compose
cp .env.example .env
python ../../tools/bootstrap_secrets.py   # operator key + JWT secret + LLM router key
# optional: set OPENROUTER_API_KEY in .env (one key, many models)
docker compose up -d
```

**Hosted (KoriSec Cloud):** sign up at [korisec.com/auth/signup](https://korisec.com/auth/signup) for a 14-day trial — managed control plane, zero ops.

This brings up Postgres, Redis, the control plane, ingest API, an optional
LLM router, the agent worker, UI, and honeypot. See
[§19.3](project_plan.md#193-runtime-processes-docker-compose-v1) for the
container map and [§20](project_plan.md#20-control-plane-api-surface) for the
control plane API.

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
