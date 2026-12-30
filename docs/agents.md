# Agent Catalog

KoriSec deploys one worker per agent role (§10). `AGENT_ROLE` env selects the
role; the `korisec-agent-worker` container scales horizontally (§19.3).

## Phase 1 — Sensing + blocking (MVP)

| Agent | Role | Input topic | Output topic |
|-------|------|-------------|--------------|
| sensor | Collects and normalizes raw signals | — | `raw.events` |
| analyst | Correlates events into campaigns | `raw.events` | `campaigns` |
| blocker | Executes network/app controls | `campaigns` | `defense.actions` |
| deceptor | Redirects high-risk traffic to honeypots | `campaigns` | `honeypot.activity` |
| orchestrator | Coordinates response, activates Fight Mode | `campaigns` | control plane API |
| notifier | Operator summaries and alerts | `campaigns`, `defense.actions` | (sink) |

## Phase 2 — Code-aware defense

| Agent | Role | Input topic | Output topic |
|-------|------|-------------|--------------|
| sentinel | Indexes repos, maps routes to handlers | `code.queries` | `code.contexts` |
| hypothesis | Proposes vulnerabilities from campaign + code | `code.contexts`, `campaigns` | `vulnerability-hypotheses` |
| patcher | Generates patches + tests | `vulnerability-hypotheses` | `patch-proposals` |
| deployment | CI → canary → production with rollback | `patch-proposals` | `deployment-statuses` |

## Phase 3 — Full swarm + red team

| Agent | Role | Input topic | Output topic |
|-------|------|-------------|--------------|
| recon | Attack-surface mapping, misconfig discovery | `recon.scan` | `recon.findings` |
| redteam | Scheduled offensive simulations | `redteam.schedule` | `redteam.findings` |
| playbook | Merges successful defenses into detection packs | `patch-proposals`, `deployment-statuses`, `redteam.findings` | `playbook.updates` |

## Running an agent

```bash
AGENT_ROLE=sensor python -m agents
AGENT_ROLE=analyst python -m agents
AGENT_ROLE=blocker python -m agents
# ... etc
```

Or via Docker:
```bash
docker run -e AGENT_ROLE=sensor -e KORISEC_API_BASE=http://control-plane:8080 \
  ghcr.io/korisec/korisec-agent-worker:0.1.0
```
