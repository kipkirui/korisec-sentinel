# KoriSec Documentation

KoriSec is an open-source, self-hosted Defense Agentic Swarm that continuously
monitors, analyzes, adapts, and responds to automated and swarm-style attacks
in real time.

The authoritative product and engineering plan is [`project_plan.md`](../project_plan.md).

## Contents

- [Installation](install.md) — Docker Compose and Kubernetes (Helm)
- [Configuration](configuration.md) — `korisec.yaml` reference
- [API Reference](api.md) — Control plane HTTP API (§20)
- [Playbooks](playbooks.md) — Bundled detection + response packs
- [Security](security.md) — Threat model, guardrails, kill switch (§13, §21)
- [Agent Catalog](agents.md) — Sensor, analyst, blocker, deceptor, orchestrator, notifier, sentinel, hypothesis, patcher, deployment, recon, redteam, playbook

## Phased roadmap

| Phase | Focus | Status |
|-------|-------|--------|
| 0 | Foundations: monorepo, CI, agent skeleton, LLM router, policy engine, Docker Compose | Complete |
| 1 | MVP sensing + blocking: survive Christmas-style OTP/VPN/proxy waves | Complete |
| 2 | Code-aware defense: Sentinel → Hypothesis → Patcher → deploy in <1 hour | Complete |
| 3 | Full swarm + red team: recon, red-teamer, playbook curator | Complete |
| 4 | Production hardening: Kubernetes operator + Helm, air-gapped mode, external audit | In progress |

## Quick start (Docker Compose)

```bash
git clone https://github.com/kipkirui/korisec-sentinel.git
cd korisec-sentinel/deploy/docker-compose
cp .env.example .env
python3 ../../tools/bootstrap_secrets.py
docker compose up -d --build
python3 ../../tools/smoke_deploy.py
```

This brings up Postgres, Redis, the control plane, ingest API, an agent worker,
and the engine UI. With the example `.env`, the UI is at `http://localhost:8088`
and the API at `http://localhost:18080`. Full steps: [install.md](install.md).

## Support

- Issues: https://github.com/kipkirui/korisec-sentinel/issues
- Product site: https://korisec.com
- Self-host guide: https://korisec.com/deploy/
