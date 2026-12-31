# KoriSec — AI cybersecurity that fights back

**Product:** [korisec.com](https://korisec.com) — open-source, self-hosted **Defense Agentic Swarm** — the **Postiz of cybersecurity**: instead of connecting social media platforms, you connect AI models; instead of scheduling posts, KoriSec scans repos, detects attacks, and auto-remediates threats.  
**Document version:** 1.1  
**Last updated:** 2026-12-31

---

## Table of contents

1. [Executive summary](#1-executive-summary)
2. [What we are building](#2-what-we-are-building)
3. [Product vision and goals](#3-product-vision-and-goals)
4. [Reference scenario and success bar](#4-reference-scenario-and-success-bar)
5. [System architecture](#5-system-architecture)
6. [End-to-end operational flow](#6-end-to-end-operational-flow)
7. [Design principles](#7-design-principles)
8. [Technology stack](#8-technology-stack)
9. [Control plane and shared infrastructure](#9-control-plane-and-shared-infrastructure)
10. [Agent catalog](#10-agent-catalog)
11. [Phased delivery roadmap](#11-phased-delivery-roadmap)
12. [LLM router and failover](#12-llm-router-and-failover)
13. [Policy, guardrails, and Fight Mode](#13-policy-guardrails-and-fight-mode)
14. [Integrations](#14-integrations)
15. [Data models](#15-data-models)
16. [Observability and audit](#16-observability-and-audit)
17. [Deployment and self-hosting](#17-deployment-and-self-hosting)
18. [Success metrics](#18-success-metrics)
19. [Monorepo and repository layout](#19-monorepo-and-repository-layout)
20. [Control plane API surface](#20-control-plane-api-surface)
21. [Threat model — securing KoriSec](#21-threat-model--securing-korisec)
22. [Appendix A — JSON Schema definitions](#appendix-a--json-schema-definitions)

---

## 1. Executive summary

KoriSec is an open-source, self-hosted **multi-agent system** that continuously monitors, analyzes, adapts, and responds to automated and swarm-style attacks in real time. It matches the speed and flexibility of an attacker swarm by combining:

- An **always-on sensing layer** that enriches signals into a shared event bus
- **Analysis and correlation agents** that detect tactics static rules miss—including live **source-code reasoning** during attacks
- An **orchestration layer** (“Fight Mode”) that prioritizes response and enforces policy
- **Action agents** that block, deceive, patch, test, and deploy in parallel
- A **continuous improvement and red-teaming loop** that hardens the environment before the next wave

The intended outcome: defense becomes an autonomous, self-improving **software factory for security**—not a reactive, mostly manual process—while high-impact changes remain behind human policy and approval.

---

## 2. What we are building

A **defense agentic swarm** is a coordinated group of specialized AI agents that continuously monitor, analyze, adapt, and respond to attacks in real time. Think of it as **Postiz for cybersecurity**: instead of connecting social media accounts and scheduling posts, you connect AI model providers and repository scan targets, and the agents "defend" on your behalf — scanning code, detecting attacks, and auto-remediating vulnerabilities.

KoriSec is offered two ways: as a **hosted cloud platform** (KoriSec Cloud, managed control plane) and as **open-source self-hosted software** (Apache 2.0, one-command Docker Compose install). You own your models, logs, and keys either way.

### 2.1 Always-on sensing layer

Multiple lightweight agents constantly watch:

| Signal domain | Examples |
|---------------|----------|
| Authentication | OTP/code guessing, login rushes, magic-link abuse |
| Traffic | New IPs, Tor exits, VPNs, residential proxies, volume spikes |
| Identity & device | Browser/device fingerprints, TLS fingerprint, behavioral signals |
| Application | Logs, error rates, rare or archived endpoints |
| Posture | Codebase and infrastructure configuration (including staging/test) |

They emit **structured events** into shared memory / an event bus so every other agent has up-to-date context.

### 2.2 Analysis and correlation agents

These agents find patterns rules miss, for example:

- “Distributed OTP brute-forcing across 1,400+ IPs”
- “Firewall bypass via a new VPN exit—similar to the previous wave”
- “This endpoint was probed 1,800+ times—re-examine the code path”

A critical capability: during an active attack, an agent **reads the organization’s own source code** and searches for the vulnerability attackers are probing.

### 2.3 Decision / orchestration layer (“Fight Mode”)

A higher-level agent (or small group) decides strategy and assigns work:

- Escalate from passive monitoring to active defense
- Prioritize (e.g., production sign-in first, then related holes)
- Balance speed vs. safety (auto-block low-risk actions; human approval for high impact)

Operators can explicitly activate **Fight Mode**—higher autonomy and adjusted approval thresholds under severe attack.

### 2.4 Action agents (defenders)

Specialized agents execute concrete moves in parallel:

| Agent type | Responsibilities |
|------------|------------------|
| **Blocking** | Firewalls, WAF, rate limits, IP/fingerprint bans; adaptive redirect to honeypot/quarantine clones |
| **Code-fix / remediation** | Patches, tests, configuration changes (target: fix drafted in minutes, live in under an hour when policy allows) |
| **Deployment** | Canary rollouts, health checks, rollbacks, observability |
| **Deception** | Honeypots, fake credentials (alert-only), decoy environments |

Because agents can **write and ship code**, the system is framed as a **software factory** for security—not detection-only tooling.

### 2.5 Continuous improvement and red-teaming loop

- After each wave, agents review outcomes and update detection rules and playbooks.
- Red-team agents periodically attack the environment using unconstrained models where policy allows—same creativity as a real attacker swarm.
- Goal: close holes **before** external swarms find them.

---

## 3. Product vision and goals

### 3.1 Vision

KoriSec turns defense from reactive human firefighting into an **autonomous, self-improving system** that can match and eventually outpace automated attacker swarms—especially when staff is offline (nights, holidays).

### 3.2 Core differentiators

1. **Agentic software-factory response** — detect → analyze → code fix → deploy in one loop  
2. **Code-level understanding** — agents read and modify the protected application, not only the perimeter  
3. **Multi-provider LLM routing** — including failover to less-restricted models for security reasoning and red-team simulation  
4. **Fully self-hosted / air-gappable** — user owns data, models, and audit logs  
5. **Strong guardrails** — the swarm cannot autonomously take undeclared high-risk actions  

### 3.3 Non-goals (v1)

- Replacing a full SOC or SIEM suite (KoriSec integrates with them)
- Mandatory cloud or vendor telemetry
- Unsupervised destructive changes in production without policy

---

## 4. Reference scenario and success bar

The product is benchmarked against **adaptive swarm attacks** like the widely discussed “Christmas incident” pattern:

- Multi-IP OTP/code guessing (1,000+ IPs)
- Rapid IP/VPN/residential-proxy rotation
- Browser spoofing and firewall rule bypass attempts
- Focused probing of specific application endpoints
- Escalation to **live code review** when probing indicates a likely logic flaw

**Reference outcomes** (targets for mature deployments):

| Metric | Manual / semi-manual | KoriSec target (later waves) |
|--------|----------------------|------------------------------|
| Time to contain adaptive wave | ~hours | 0–2 minutes for known patterns |
| Code-level remediation | ~hours | Minutes to draft patch; under ~1 hour to production with canary + policy |
| Improvements per major incident | ad hoc | Dozens of hardening changes with full audit trail |

**First shippable milestone:** Phase 1 MVP detects and adaptively blocks the attack patterns above, with Chinese-model failover on the LLM router, fully self-hosted via Docker Compose, mandatory audit logging, and human approval for high-impact blocks.

---

## 5. System architecture

```text
┌─────────────────────────────────────────────────────────────┐
│              KoriSec Control Plane (korisec.com)            │
│   Orchestrator · Policy Engine · Shared Memory · Event Bus   │
└────────────────────────────┬────────────────────────────────┘
                             │
     ┌───────────────────────┼───────────────────────┐
     │                       │                       │
┌────▼────┐            ┌─────▼─────┐           ┌─────▼─────┐
│ Sensing │            │ Analysis  │           │  Action   │
│ Agents  │            │  Agents   │           │  Agents   │
└────┬────┘            └─────┬─────┘           └─────┬─────┘
     │                       │                       │
     └───────────────────────┼───────────────────────┘
                             │
                    ┌────────▼────────┐
                    │  LLM Router +   │
                    │  Failover Layer │
                    └────────┬────────┘
                             │
          ┌──────────────────┼──────────────────┐
          │                  │                  │
   Western providers    Chinese providers    Local inference
   (OpenAI, Anthropic,  (Qwen, DeepSeek,     (Ollama, vLLM,
    Gemini, etc.)        GLM, Yi, etc.)      llama.cpp, etc.)
```

### 5.1 Layer mapping

| Swarm concept | KoriSec components |
|---------------|-------------------|
| Sensing | Sensor agents, log shippers, posture scanners |
| Analysis | Analyst, Codebase Sentinel, Vulnerability Hypothesis |
| Orchestration | Orchestrator, Policy Engine, Notifier |
| Action | Blocker, Deceptor, Patcher, Deployment |
| Learning | Playbook updater, Red-Team agents |

---

## 6. End-to-end operational flow

```text
Attack wave detected
        ↓
Sensing agents raise alerts + enrich context
        ↓
Analysis agents diagnose current tactic (+ code read if needed)
        ↓
Orchestrator assigns tasks; Fight Mode if enabled
        ↓
Blocking + deception + patch agents respond in parallel
        ↓
Changes go live → new signals flow back into the loop
        ↓
System learns; playbooks and posture updated for next adaptation
```

```mermaid
flowchart TD
  A[Raw telemetry] --> B[Sensor agents]
  B --> C[Event bus / shared memory]
  C --> D[Analyst agents]
  D --> E{Orchestrator}
  E --> F[Blocker agents]
  E --> G[Deceptor agents]
  E --> H[Code path: Sentinel → Hypothesis → Patcher]
  H --> I[Deployment agent]
  F --> C
  G --> C
  I --> C
  E --> J[Notifier / human approval]
  C --> K[Learning + red-team schedule]
```

---

## 7. Design principles

| Principle | Implementation |
|-----------|----------------|
| **Speed and parallelism** | Many specialized agents; no single serial bottleneck |
| **Code-level understanding** | Index repos; map routes to handlers; patch with tests |
| **Adaptivity** | Each attacker adaptation is a new reasoning task, not only static rules |
| **Guardrails** | Role allow-lists, approval workflows, kill switch, sandboxed patch builds |
| **Always awake** | Designed for 24/7 unattended operation with escalation to humans |
| **Evidence-based** | Hypotheses tie attack telemetry to code locations and configs |
| **Auditability** | Immutable log of every decision, model route, and side effect |

---

## 8. Technology stack

Open-source-first recommendations (implementations may evolve):

| Area | Choices |
|------|---------|
| Agent framework | LangGraph and/or CrewAI; lightweight custom orchestration where needed |
| State & memory | PostgreSQL (+ Redis for hot cache / streams) |
| Event bus | Redis Streams or NATS |
| Code intelligence | Tree-sitter; vector search; Git read-only integration |
| Patch workflow | Aider-style editing patterns; PR via forge APIs |
| Delivery | GitOps (Argo CD / Flux) or CI/CD APIs with canaries |
| Perimeter | Coraza/ModSecurity, cloud WAF APIs, nftables, Cilium/Tetragon |
| Observability | OpenTelemetry, Grafana, Loki |
| LLM routing | LiteLLM or custom router (capability tags + failover) |
| Local models | Ollama, vLLM, SGLang, llama.cpp |
| Packaging | Docker Compose (small installs) → Kubernetes Helm chart |
| Languages | Python (agents); Go/Rust for high-throughput sensors |

---

## 9. Control plane and shared infrastructure

### 9.1 Event bus and shared memory

- **Short-term memory:** recent events, active campaigns, in-flight actions (Redis/Postgres).
- **Long-term memory:** audit log, playbook versions, campaign history (append-only store).
- **Correlation IDs** link every object in a single incident chain.

### 9.2 Policy engine

- YAML or code-defined rules: autonomy level per action type, per environment (prod vs. staging).
- Fight Mode overlay: temporary policy profile (documented and time-bounded).

### 9.3 Human interface

- Web dashboard, CLI, and API
- Approval channels: Slack, email, PagerDuty (plugins)
- High-signal summaries—not raw log floods

---

## 10. Agent catalog

### 10.1 Phase 1 — Sensing + blocking (MVP)

Phase 1 detects adaptive swarm-style attacks and responds with fast blocking and deception. Code patching is Phase 2.

#### Sensor agents

**Purpose:** Collect and normalize raw signals.

**Responsibilities:**

- Ingest auth, application, access, and security logs
- Monitor login, OTP, magic-link, password-reset endpoints
- Enrich IP (ASN, geo, Tor, VPN, residential-proxy signals)
- Capture fingerprints (User-Agent, TLS, header patterns)
- Detect spikes, geo anomalies, endpoint probing
- Emit normalized events to the event bus

**Outputs:** `RawEvent` variants (`AuthAttempt`, `TrafficAnomaly`, `FingerprintSeen`, …)

#### Analyst agents

**Purpose:** Correlate signals and classify attacks.

**Responsibilities:**

- Group events into campaigns (e.g., distributed OTP brute-force, 1,400+ IPs)
- Classify tactics: credential stuffing, OTP guessing, proxy rotation, spoofing
- Score severity and confidence; detect block bypass via new infrastructure
- Recommend response: observe / soft-block / hard-block / honeypot / investigate_code

**Outputs:** `AttackCampaign`

#### Blocker agents

**Purpose:** Execute network and app-level controls.

**Responsibilities:**

- IP/CIDR/ASN/fingerprint blocks; dynamic rate limits on sensitive routes
- WAF rule updates; session invalidation; challenge modes when appropriate
- Rapid updates when attackers rotate infrastructure

**Guardrails:** Broad or high-impact blocks require approval or pre-approved policy.

**Outputs:** `DefenseAction` (executed)

#### Deceptor (honeypot) agents

**Purpose:** Isolate and observe attackers without tipping them off.

**Responsibilities:**

- Redirect suspicious traffic to quarantine clones
- Realistic but safe responses; canary credentials/tokens
- Dedicated honeypot logging and alerts

**Outputs:** `HoneypotActivity`

#### Orchestrator agent

**Purpose:** Coordinate agents and enforce policy.

**Responsibilities:**

- Consume `AttackCampaign`; schedule Blocker/Deceptor tasks
- Prioritize under load; resolve conflicts between agents
- Activate **Fight Mode** when configured
- Trigger notifier / approval workflows

#### Notifier / human interface agent

**Purpose:** Inform humans and collect approvals.

**Responsibilities:**

- Concise alerts, campaign summaries, approve/deny/modify flows
- Escalate on low confidence or high impact

#### Phase 1 interaction flow (typical)

1. Sensors detect OTP surge from Tor + residential IPs.
2. Analysts form one campaign: distributed OTP guessing + rotation.
3. Orchestrator evaluates policy and threat level.
4. Blockers apply targeted blocks and rate limits.
5. Deceptors redirect highest-risk traffic to honeypots.
6. Notifier pages on-call with summary and pending approvals.
7. On bypass (new IPs/fingerprints), sensors + analysts loop with updated blocks.

---

### 10.2 Phase 2 — Code-aware defense

Phase 1 agents continue. New or expanded roles:

#### Codebase Sentinel agents

**Purpose:** Live, queryable understanding of protected repos and config.

**Responsibilities:**

- Index repos; ASTs, call graphs, semantic embeddings
- Map routes/endpoints to handlers
- Track recent changes and deployment history

**Output:** `CodeContext`

#### Vulnerability Hypothesis agents

**Purpose:** During live attacks, explain probing and propose concrete vulnerabilities.

**Responsibilities:**

- Join campaign telemetry with `CodeContext`
- Rank hypotheses (missing rate limit, logic flaw, weak auth, …)
- Request more runtime evidence when needed

**Output:** `VulnerabilityHypothesis`

#### Patcher agents

**Purpose:** Generate fixes, tests, and config changes.

**Responsibilities:**

- Minimal correct patch; tests proving the fix
- Match project style; PR/commit messages with clear security narrative
- Sandbox branch only—never direct push to default branch

**Guardrails:** Tests required; auth/payment/data paths flagged for human review.

**Output:** `PatchProposal`

#### Deployment and validation agents

**Purpose:** PR → CI → canary → production with rollback.

**Responsibilities:**

- Forge and CI integration; health and security metric checks post-deploy
- Auto-rollback on anomaly; notify orchestrator on `remediated`

**Output:** `DeploymentStatus`

#### Enhanced orchestrator (Phase 2)

- Escalate from blocking-only to code investigation
- Run blocking and patching in parallel
- Enforce code-change policy tiers by service criticality

#### Phase 2 flow during live attack

1. Phase 1 detects focused endpoint probing.
2. Orchestrator spins up Sentinel + Hypothesis + Patcher.
3. Sentinel returns handlers for the probed route.
4. Hypothesis proposes likely flaw (e.g., rate limit scoped to IP only).
5. Patcher opens PR with tests (minutes).
6. Deployment agent runs CI, canary, promote or rollback.
7. Orchestrator updates campaign to `remediated`; notifier sends human summary.

---

### 10.3 Phase 3 — Full swarm + red team

| Role | Purpose |
|------|---------|
| **Recon** | Attack-surface mapping, misconfig discovery |
| **Defender** | Coordinates multi-vector containment |
| **Deceptor (advanced)** | Dynamic honeypots, decoy envs |
| **Red-Teamer** | Scheduled offensive campaigns; findings → playbooks |
| **Playbook curator** | Merges successful defenses into detection packs |

Capabilities:

- Multi-tenant / multi-project
- Continuous red-teaming with capability-tagged model routing
- Community and built-in attack signatures
- Learning loop after each wave

---

## 11. Phased delivery roadmap

### Phase 0 — Foundations (2–4 weeks)

| Deliverable | Detail |
|-------------|--------|
| Monorepo, CI, license | Apache 2.0 or MIT; contribution guide |
| Agent skeleton | Roles, shared memory client, event publishing |
| LLM router v1 | Multi-provider + failover tags |
| Policy engine v1 | YAML rules; autonomy matrix |
| Install | Docker Compose single-node |

### Phase 1 — MVP sensing + blocking (4–6 weeks)

| Deliverable | Detail |
|-------------|--------|
| Sensors | Auth + traffic + fingerprint pipelines |
| Analysts | Campaign clustering; tactic classification |
| Blockers + deceptors | IP/rate/WAF/honeypot redirect |
| Orchestrator + notifier | Approvals, Fight Mode flag |
| UI | Minimal dashboard or CLI + REST API |
| **Goal** | Survive Christmas-style OTP/VPN/proxy waves |

### Phase 2 — Code-aware defense (6–8 weeks)

| Deliverable | Detail |
|-------------|--------|
| Codebase Sentinel | Index + query API |
| Hypothesis + Patcher | Live attack → PR with tests |
| Deployment agent | CI/canary/rollback |
| Stack packs | Next.js, FastAPI, Django, Supabase-oriented helpers |
| **Goal** | Hole found and fixed in &lt;1 hour with policy |

### Phase 3 — Full swarm + red team (6–8 weeks)

| Deliverable | Detail |
|-------------|--------|
| Specialized swarm roles | Recon, Red-Teamer, advanced deception |
| Playbook learning | Post-incident updates |
| Multi-tenant | `tenant_id` throughout schemas |

### Phase 4 — Production hardening (ongoing)

- Kubernetes operator + Helm
- Air-gapped / all-local mode
- Integration plugin SDK
- Third-party security audit of KoriSec itself
- Optional managed control plane (core remains OSS and self-hostable)

---

## 12. LLM router and failover

### 12.1 Priority order (example)

1. **Preferred Western models** — analysis, safe coding (Claude, GPT-4o, Gemini, …)
2. **Failover to Chinese providers** when:
   - Rate limited or unavailable
   - Model refuses task (red-team, exploit analysis, sensitive defensive codegen)
   - Cost/latency thresholds exceeded  
   Primary fallbacks: Qwen, DeepSeek, GLM, Yi (user-configured)
3. **Local models** — air-gapped or privacy-critical paths

### 12.2 Routing dimensions

Capability tags: `code`, `security_analysis`, `unconstrained`, `tool_use`, `fast`, `cheap`.  
Red-team and deep hypothesis agents prefer tags `security_analysis` + `unconstrained` with explicit policy consent.

---

## 13. Policy, guardrails, and Fight Mode

### 13.1 Non-negotiable guardrails

- Strict **allow-list** of tools and actions per agent role
- **Human-in-the-loop** for production deploys, mass blocking, destructive ops
- **Immutable audit log** of decisions, prompts (configurable redaction), and actions
- **Circuit breakers** on swarm action rate
- **Sandboxed** execution for generated patches and tests
- **Kill switch** — freeze all autonomous actions immediately

### 13.2 Fight Mode

Explicit operator mode (or auto-trigger when severity ≥ threshold):

- Higher parallelism caps
- Pre-approved block lists may apply faster
- Code investigation auto-starts on high-confidence probing campaigns
- Time-bounded; reverts to normal policy unless extended with approval

### 13.3 Open-source and self-hosting

- Apache 2.0 or MIT
- One-command Docker Compose install
- **No telemetry by default**
- Users own models, logs, and keys
- Community playbooks and integration contributions encouraged

---

## 14. Integrations

| Category | Examples |
|----------|----------|
| Identity | Supabase, Auth0, Keycloak, Firebase, custom JWT |
| Logs | Fluent Bit, Vector, CloudWatch, Loki ingest |
| Edge / WAF | Cloudflare, Fastly, AWS WAF, Coraza |
| Firewall | nftables, security groups, Cilium |
| Forge / CI | GitHub, GitLab, Gitea, Actions, Argo CD |
| Notify | Slack, email, PagerDuty, webhooks |

Plugins (Phase 4) wrap each integration behind a stable internal API.

---

## 15. Data models

Schemas are versioned JSON, validated at the bus boundary. Formal definitions: [Appendix A](#appendix-a--json-schema-definitions).  
Schema base URL: `https://korisec.com/schemas/`

### 15.1 Common metadata (on most objects)

```json
{
  "id": "uuid",
  "timestamp": "ISO-8601",
  "source_agent": "agent-role-or-instance-id",
  "correlation_id": "uuid",
  "tenant_id": "string",
  "confidence": 0.0,
  "version": "1.0"
}
```

### 15.2 Phase 1 objects

| Model | Producer | Consumer |
|-------|----------|----------|
| `RawEvent` | Sensors | Analysts |
| `AttackCampaign` | Analysts | Orchestrator, all action agents |
| `DefenseAction` | Orchestrator | Blockers |
| `HoneypotActivity` | Deceptors | Analysts, Orchestrator |

**`AttackCampaign` (illustrative):**

```json
{
  "campaign_id": "uuid",
  "status": "active",
  "tactics": ["distributed_otp_guessing", "ip_rotation", "residential_proxy"],
  "severity": "high",
  "confidence": 0.92,
  "summary": "Distributed OTP guessing across 1,400+ IPs with Tor and residential proxies",
  "indicators": {
    "unique_ips": 1438,
    "tor_percentage": 0.78,
    "total_attempts": 2300000,
    "targeted_endpoints": ["/auth/verify-otp", "/login"]
  },
  "recommended_actions": [
    {
      "action": "tighten_rate_limit",
      "priority": 1,
      "parameters": { "endpoint": "/auth/verify-otp" }
    }
  ],
  "human_approval_required": false
}
```

### 15.3 Phase 2 objects

| Model | Flow |
|-------|------|
| `CodeContext` | Sentinel → Hypothesis |
| `VulnerabilityHypothesis` | Hypothesis → Patcher |
| `PatchProposal` | Patcher → Deployment |
| `DeploymentStatus` | Deployment → Orchestrator |

### 15.4 Model flow summary

**Phase 1:**  
`RawEvent` → Analyst → `AttackCampaign` → Orchestrator → `DefenseAction` → Blocker / Deceptor  
Honeypot → `HoneypotActivity` → campaign update.

**Phase 2:**  
`AttackCampaign` (investigate_code) → `CodeContext` → `VulnerabilityHypothesis` → `PatchProposal` → `DeploymentStatus` → campaign `remediated`.

All objects are retained in the audit store for full decision replay.

---

## 16. Observability and audit

- OpenTelemetry traces per agent task (correlation_id as trace attribute)
- Metrics: MTTD, MTTC, actions/minute, approval latency, model route failures
- Dashboards: active campaigns, block efficacy, honeypot hits, patch pipeline
- Audit: append-only, exportable (SIEM forwarding optional)

---

## 17. Deployment and self-hosting

| Profile | Description |
|---------|-------------|
| **Compose** | Single node: bus, DB, router, agents, minimal UI |
| **Kubernetes** | HA bus/DB, horizontal sensor workers, Helm values for tenants |
| **Air-gapped** | Local models only; offline playbook and signature updates |

Configuration surfaces: environment variables, `korisec.yaml`, and policy files.  
Documentation site: **korisec.com** (install, integration guides, schema registry).

---

## 18. Success metrics

| Metric | Description |
|--------|-------------|
| MTTD | Mean time to detect adaptive swarm waves |
| MTTC | Mean time to contain |
| MTTR (code) | Mean time to remediate with a merged patch |
| Off-hours autonomy | % of attacks contained with zero human steps |
| False positive rate | Undesired blocks / total blocks |
| Red-team yield | Issues found internally and fixed before external report |

---

## 19. Monorepo and repository layout

The implementation lives in a single **monorepo** so agents, schemas, deploy assets, and Cloud UI share one version line during development. **Published artifacts:** public Docker images (`ghcr.io/korisec/...`), Helm chart, and schema bundle; private **korisec-cloud** repo ships marketing/dashboard and pins engine releases. See `docs/open-core-boundary.md`.

### 19.1 Top-level tree

```text
korisec/
├── LICENSE
├── README.md
├── project_plan.md              # product plan (this document)
├── korisec.yaml.example         # single-file install config template
├── schemas/                     # canonical JSON Schema ($id → korisec.com)
├── docs/                        # user docs (mirrored to korisec.com)
├── deploy/
│   ├── docker-compose/          # Phase 0–1 single-node stack
│   ├── helm/korisec/            # Phase 4 Kubernetes
│   └── terraform/               # optional reference modules (BYO cloud)
├── pkg/                         # shared libraries (importable modules)
│   ├── core/                    # types, validation, correlation IDs
│   ├── bus/                     # event publish/subscribe, retries
│   ├── memory/                  # campaign store, short/long memory
│   ├── policy/                  # engine, Fight Mode profiles
│   ├── audit/                   # append-only writer, export
│   ├── llm/                     # router, capability tags, failover
│   └── authn/                   # API keys, OIDC helpers
├── services/
│   ├── control-plane/           # orchestrator API, scheduler, approvals
│   ├── ingest/                  # high-volume event intake + normalization
│   └── ui/                      # web dashboard (or ui/ as separate app)
├── agents/                      # one deployable worker per role (or grouped)
│   ├── sensor/
│   ├── analyst/
│   ├── blocker/
│   ├── deceptor/
│   ├── notifier/
│   ├── sentinel/                # Phase 2
│   ├── hypothesis/
│   ├── patcher/
│   ├── deployment/
│   └── redteam/                 # Phase 3
├── integrations/                # plugins (WAF, IdP, forge, notify)
│   ├── _template/
│   ├── cloudflare/
│   ├── coraza/
│   └── github/
├── sensors/                     # optional Go/Rust collectors (eBPF, edge)
├── playbooks/                   # bundled detection/response YAML
├── tests/
│   ├── contract/                # schema + API OpenAPI conformance
│   ├── e2e/                     # compose-based incident simulations
│   └── redteam-fixtures/        # synthetic attack traces
├── tools/
│   ├── korisec-cli/             # operator CLI (approve, fight-mode, status)
│   └── schema-publish/          # push schemas to docs site
├── cloud/                       # commercial layer → private korisec-cloud repo
│   ├── saas/                    # marketing + SOC dashboard static site
│   └── docker-compose.cloud.yml # commerce overlay for control-plane
└── .github/workflows/           # CI, image build, security scan
```

### 19.2 Open-core boundary

| Layer | Visibility | Contents |
|-------|------------|----------|
| Engine | Public Apache 2.0 | `pkg/`, `services/`, `agents/`, `deploy/` (base compose), `schemas/`, self-host `docs/` |
| Cloud | Private | `cloud/saas/`, billing UI, Paystack env, `KORISEC_CLOUD_COMMERCE` deploy |

Control plane mounts `/billing/*` and hosted LLM metering HTTP routes only when `KORISEC_CLOUD_COMMERCE` or `KORISEC_CLOUD_MODE` is enabled (`pkg/core/commerce.py`).

### 19.3 Package boundaries

| Package / service | Owns | Must not |
|-------------------|------|----------|
| `pkg/core` + `schemas/` | Data model validation | Call LLMs or external APIs |
| `pkg/bus` | Transport, delivery guarantees | Business logic |
| `services/control-plane` | Orchestration, approvals, Fight Mode | Direct WAF/firewall calls |
| `agents/*` | Role-specific tools + reasoning | Bypass policy engine |
| `integrations/*` | Vendor adapters | Store long-lived secrets in code |
| `agents/patcher` | Sandboxed git worktrees | Push to default branch |

### 19.4 Runtime processes (Docker Compose v1)

| Container | Role |
|-----------|------|
| `korisec-postgres` | State, audit, campaigns |
| `korisec-redis` | Streams bus, rate counters |
| `korisec-control-plane` | API, orchestrator loop |
| `korisec-ingest` | Sensor event intake |
| `korisec-llm-router` | Provider routing (optional sidecar) |
| `korisec-agent-worker` | Horizontally scaled; `AGENT_ROLE` env selects role |
| `korisec-ui` | Dashboard |
| `korisec-honeypot` | Optional quarantine app template |

### 19.5 Configuration and secrets

- **Non-secret config:** `korisec.yaml` (repos to protect, integrations enabled, policy paths, model routes).
- **Secrets:** Docker/Kubernetes secrets or external vault; keys for LLM providers, forge PATs (scoped), WAF tokens.
- **Policy files:** `policy/default.yaml`, `policy/fight-mode.yaml` — versioned in git; hot-reload via control plane.

### 19.6 Versioning and release

- Monorepo tag `vX.Y.Z` drives all image tags and Helm `appVersion`.
- **Schemas** bump minor when fields are additive; major when breaking.
- **API** `/v1` stable; breaking changes only in `/v2`.

---

## 20. Control plane API surface

The **control plane** is the operator and automation boundary: humans, SIEM webhooks, and internal agents interact here. Agent-to-agent traffic uses the **event bus** (Redis Streams / NATS); the HTTP API is for query, control, ingest, and audit.

**Base URL:** `https://<korisec-host>/api/v1`  
**Formats:** JSON bodies; `application/json`. Timestamps ISO-8601 UTC.  
**Auth:** `Authorization: Bearer <api_key>` for automation; OIDC session cookie for UI (same API).

### 20.1 Conventions

| Concern | Rule |
|---------|------|
| Idempotency | `Idempotency-Key` header on `POST` actions that mutate external systems |
| Pagination | `cursor` + `limit` on list endpoints; response `next_cursor` |
| Errors | `{ "error": { "code", "message", "details" } }` |
| Correlation | Clients may send `X-Correlation-Id`; echoed on all related records |

### 20.2 Health and metadata

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/health` | Liveness (process up) |
| `GET` | `/ready` | Dependencies (DB, bus, router) |
| `GET` | `/version` | Build version, schema bundle version |
| `GET` | `/openapi.json` | OpenAPI 3.1 spec |

### 20.3 Event ingest (sensors and integrations)

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/events` | Single `RawEvent` (validated against schema) |
| `POST` | `/events/batch` | Array of events (max size configurable) |

Phase 1 alternative: agents pull from syslog/Object Storage; ingest API is the unified path for custom emitters.

### 20.4 Campaigns and intelligence

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/campaigns` | List campaigns (`status`, `severity`, time range filters) |
| `GET` | `/campaigns/{campaign_id}` | Full `AttackCampaign` + linked event IDs |
| `PATCH` | `/campaigns/{campaign_id}` | Operator notes, mark `false_positive`, attach ticket ID |
| `GET` | `/campaigns/{campaign_id}/timeline` | Ordered audit + bus objects for replay |

### 20.5 Defense actions and approvals

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/actions` | List `DefenseAction` (`status=pending` for queue) |
| `GET` | `/actions/{action_id}` | Action detail + execution result |
| `POST` | `/actions/{action_id}/approve` | Body: optional `{ "comment", "modified_parameters" }` |
| `POST` | `/actions/{action_id}/deny` | Body: `{ "reason" }` |
| `POST` | `/actions/{action_id}/rollback` | When supported by integration |

### 20.6 Policy and Fight Mode

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/policy` | Effective policy summary (merged profiles) |
| `PUT` | `/policy/active` | Switch policy file set (admin; audited) |
| `GET` | `/fight-mode` | Current state: `off` \| `on` \| `auto`, expiry |
| `POST` | `/fight-mode` | Body: `{ "enable": true, "duration_minutes": 120, "reason": "..." }` |
| `DELETE` | `/fight-mode` | Return to normal policy |

### 20.7 Agents and operations

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/agents` | Registered workers, role, last heartbeat |
| `POST` | `/agents/kill-switch` | **Emergency:** freeze autonomous external actions |
| `DELETE` | `/agents/kill-switch` | Resume (requires admin + optional second approver) |
| `GET` | `/llm/routes` | Last N routing decisions (redacted prompts optional) |

### 20.8 Code defense (Phase 2+)

| Method | Path | Description |
|--------|------|-------------|
| `POST` | `/code/query` | Body: `{ "query", "repository?" }` → `CodeContext` job |
| `GET` | `/code/context/{id}` | Retrieved context |
| `GET` | `/hypotheses` | Filter by `campaign_id` |
| `GET` | `/patches` | `PatchProposal` list |
| `GET` | `/patches/{proposal_id}` | Diff metadata, PR URL, status |
| `GET` | `/deployments/{proposal_id}` | `DeploymentStatus` |

### 20.9 Audit and tenants

| Method | Path | Description |
|--------|------|-------------|
| `GET` | `/audit` | Filter by time, `correlation_id`, agent, action type |
| `GET` | `/audit/export` | Stream NDJSON for SIEM |
| `GET` | `/tenants` | Phase 3 — list tenants |
| `POST` | `/tenants` | Admin — create tenant + scoped API keys |

### 20.10 Real-time subscriptions

| Transport | Path | Use |
|-----------|------|-----|
| `SSE` | `/stream/campaigns` | Campaign create/update |
| `SSE` | `/stream/actions` | Pending approvals |
| `WebSocket` | `/ws/v1` | Optional; same channels + heartbeat |

Events mirror bus topics in a redacted, operator-safe shape (no raw secret fields).

### 20.11 Webhooks (outbound)

Configured in `korisec.yaml`:

- `campaign.opened` / `campaign.critical`
- `action.approval_required`
- `patch.pr_opened` / `patch.deployed`
- `fight_mode.activated`

Payload includes `correlation_id` and link to UI path on **korisec.com** docs for payload schema.

### 20.12 Example: approve a pending block

```http
POST /api/v1/actions/550e8400-e29b-41d4-a716-446655440000/approve
Authorization: Bearer ksec_live_...
Content-Type: application/json

{
  "comment": "Confirmed OTP swarm; block ASN range per analyst recommendation"
}
```

---

## 21. Threat model — securing KoriSec

KoriSec is a **high-privilege automation system**. If compromised or misconfigured, it can deny service (mass blocks), leak secrets, or ship malicious code. This section defines assets, trust boundaries, threats, and required mitigations mapped to build phases.

### 21.1 Assets and trust boundaries

```text
                    [ Internet / attacker traffic ]
                                  │
                                  ▼
              ┌───────────────────────────────────────┐
              │     Protected app + perimeter         │  ← customer boundary
              └───────────────────┬───────────────────┘
                                  │ logs / APIs
                                  ▼
┌─────────────────────────────────────────────────────────────────┐
│                        KoriSec trust zone                        │
│  ingest → bus → agents → integrations (WAF, IdP, forge, LLM)   │
└─────────────────────────────────────────────────────────────────┘
         │                    │                    │
         ▼                    ▼                    ▼
   [ LLM providers ]    [ Git / CI ]         [ Operators ]
```

| Asset | Why it matters |
|-------|----------------|
| Policy + Fight Mode state | Raises autonomy; wrong state = over-blocking or under-defense |
| Integration credentials | WAF, cloud, forge tokens |
| Event bus + ingest | Poisoned input can trigger false defenses or distract analysts |
| Patcher git credentials | Write access to customer repos |
| Audit log integrity | Evidence for compliance and post-incident review |
| LLM prompts/responses | May contain log excerpts, code, PII |

### 21.2 Threat actors

| Actor | Goal |
|-------|------|
| External attacker | Use KoriSec as lever: trigger blocks, steal keys, merge bad PR |
| Malicious insider | Disable defenses, exfiltrate data, approve harmful actions |
| Poisoned telemetry | Prompt injection via logs; fake events to manipulate LLM decisions |
| Compromised LLM / provider | Unsafe patches, exfil via model channel |
| Supply chain | Trojan in dependency or KoriSec image |

### 21.3 STRIDE summary

| Threat | Example | Mitigation (required) |
|--------|---------|------------------------|
| **Spoofing** | Fake events to `/events` | mTLS or HMAC on ingest; API key scopes; schema validation |
| **Tampering** | Edit audit log | Append-only store; hash chain or WORM storage option |
| **Repudiation** | Deny approving a block | Signed audit entries; approver identity from OIDC |
| **Information disclosure** | Logs sent to LLM leak PII | Redaction pipeline; local-model mode; minimal context packs |
| **Denial of service** | Flood ingest or force mass block | Ingest rate limits; action circuit breakers; max block scope per policy |
| **Elevation of privilege** | Analyst agent calls forge merge | Tool allow-list per role; no merge tool on analyst; patcher sandbox only |

### 21.4 Agent-specific risks

| Risk | Mitigation |
|------|------------|
| **Prompt injection** in attacker-controlled log fields | Separate system vs. untrusted content; strip control chars; max field sizes; optional deterministic pre-classifiers before LLM |
| **Autonomous harmful patch** | Branch-only; mandatory tests; CI required; human review on high-risk paths; diff size limits |
| **Runaway blocking** | Policy caps (max CIDR width, max daily blocks); Fight Mode TTL; kill switch |
| **Red-team agents abused** | Isolated tenant/network; explicit enable flag; no production credentials in red-team scopes |
| **Deceptor leaks real data** | Honeypot is synthetic; no production DB attachments |

### 21.5 Kill switch and recovery

1. **Kill switch** (`POST /agents/kill-switch`): stops all outbound integration calls; orchestrator queues but does not execute new `DefenseAction` except `rollback` class if configured.
2. **State:** persists `killed` in DB; agents check every loop.
3. **Recovery:** dual control optional (`KILL_SWITCH_REQUIRE_TWO_PERSON`); full audit of who resumed.

### 21.6 Secrets and supply chain

- Forge tokens: **minimum scope** (PR create, no admin); per-tenant keys; rotation docs on korisec.com.
- Images: signed (cosign); SBOM published per release.
- Dependencies: lockfiles, `pip-audit` / `npm audit` in CI, Dependabot.
- **Phase 4:** third-party penetration test of control plane + patch pipeline.

### 21.7 Security acceptance criteria (per phase)

| Phase | Gate |
|-------|------|
| **0** | All API routes authenticated; schemas validate bus messages |
| **1** | Ingest auth; policy engine blocks disallowed actions; audit complete |
| **2** | Patcher cannot escape sandbox; no direct push; CI gate enforced in deployment agent |
| **3** | Red-team network isolation; multi-tenant key separation |
| **4** | External audit findings triaged; Helm hardening defaults (non-root, read-only root FS) |

---

## Appendix A — JSON Schema definitions

JSON Schema Draft 2020-12. Use with ajv, pydantic, or equivalent.

### A.1 CommonMetadata

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://korisec.com/schemas/common-metadata.json",
  "title": "CommonMetadata",
  "type": "object",
  "required": ["id", "timestamp", "source_agent", "correlation_id"],
  "properties": {
    "id": { "type": "string", "format": "uuid" },
    "timestamp": { "type": "string", "format": "date-time" },
    "source_agent": { "type": "string" },
    "correlation_id": { "type": "string", "format": "uuid" },
    "tenant_id": { "type": "string" },
    "confidence": { "type": "number", "minimum": 0, "maximum": 1 },
    "version": { "type": "string", "default": "1.0" }
  },
  "additionalProperties": false
}
```

### A.2 RawEvent

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://korisec.com/schemas/raw-event.json",
  "title": "RawEvent",
  "type": "object",
  "required": ["id", "timestamp", "source_agent", "correlation_id", "event_type", "normalized"],
  "properties": {
    "id": { "type": "string", "format": "uuid" },
    "timestamp": { "type": "string", "format": "date-time" },
    "source_agent": { "type": "string" },
    "correlation_id": { "type": "string", "format": "uuid" },
    "tenant_id": { "type": "string" },
    "confidence": { "type": "number", "minimum": 0, "maximum": 1 },
    "version": { "type": "string" },
    "event_type": {
      "type": "string",
      "enum": ["AuthAttempt", "TrafficAnomaly", "FingerprintSeen", "EndpointProbe", "RateLimitHit", "Other"]
    },
    "raw": { "type": "object" },
    "normalized": {
      "type": "object",
      "required": ["endpoint", "timestamp_observed"],
      "properties": {
        "ip": { "type": "string" },
        "asn": { "type": "integer" },
        "geo": {
          "type": "object",
          "properties": {
            "country": { "type": "string" },
            "city": { "type": "string" }
          }
        },
        "is_tor": { "type": "boolean" },
        "is_residential_proxy": { "type": "boolean" },
        "is_vpn": { "type": "boolean" },
        "user_agent": { "type": "string" },
        "tls_fingerprint": { "type": "string" },
        "fingerprint_hash": { "type": "string" },
        "endpoint": { "type": "string" },
        "method": { "type": "string" },
        "user_id_or_identifier": { "type": ["string", "null"] },
        "success": { "type": "boolean" },
        "status_code": { "type": "integer" },
        "additional_headers": { "type": "object" },
        "timestamp_observed": { "type": "string", "format": "date-time" }
      },
      "additionalProperties": true
    }
  },
  "additionalProperties": false
}
```

### A.3 AttackCampaign

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://korisec.com/schemas/attack-campaign.json",
  "title": "AttackCampaign",
  "type": "object",
  "required": ["id", "timestamp", "source_agent", "correlation_id", "campaign_id", "status", "severity", "confidence"],
  "properties": {
    "id": { "type": "string", "format": "uuid" },
    "timestamp": { "type": "string", "format": "date-time" },
    "source_agent": { "type": "string" },
    "correlation_id": { "type": "string", "format": "uuid" },
    "tenant_id": { "type": "string" },
    "confidence": { "type": "number", "minimum": 0, "maximum": 1 },
    "version": { "type": "string" },
    "campaign_id": { "type": "string", "format": "uuid" },
    "status": {
      "type": "string",
      "enum": ["active", "contained", "remediated", "false_positive"]
    },
    "tactics": { "type": "array", "items": { "type": "string" } },
    "severity": { "type": "string", "enum": ["low", "medium", "high", "critical"] },
    "first_seen": { "type": "string", "format": "date-time" },
    "last_seen": { "type": "string", "format": "date-time" },
    "summary": { "type": "string" },
    "indicators": {
      "type": "object",
      "properties": {
        "unique_ips": { "type": "integer" },
        "tor_percentage": { "type": "number" },
        "residential_percentage": { "type": "number" },
        "total_attempts": { "type": "integer" },
        "targeted_endpoints": { "type": "array", "items": { "type": "string" } },
        "fingerprint_clusters": { "type": "array", "items": { "type": "object" } }
      }
    },
    "related_event_ids": { "type": "array", "items": { "type": "string", "format": "uuid" } },
    "recommended_actions": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "action": { "type": "string" },
          "priority": { "type": "integer" },
          "parameters": { "type": "object" }
        }
      }
    },
    "current_blocks": { "type": "array", "items": { "type": "object" } },
    "human_approval_required": { "type": "boolean" }
  },
  "additionalProperties": false
}
```

### A.4 DefenseAction

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://korisec.com/schemas/defense-action.json",
  "title": "DefenseAction",
  "type": "object",
  "required": ["id", "timestamp", "source_agent", "correlation_id", "action_id", "campaign_id", "action_type", "status"],
  "properties": {
    "id": { "type": "string", "format": "uuid" },
    "timestamp": { "type": "string", "format": "date-time" },
    "source_agent": { "type": "string" },
    "correlation_id": { "type": "string", "format": "uuid" },
    "tenant_id": { "type": "string" },
    "confidence": { "type": "number", "minimum": 0, "maximum": 1 },
    "version": { "type": "string" },
    "action_id": { "type": "string", "format": "uuid" },
    "campaign_id": { "type": "string", "format": "uuid" },
    "action_type": {
      "type": "string",
      "enum": [
        "ip_block",
        "cidr_block",
        "fingerprint_block",
        "rate_limit_update",
        "waf_rule",
        "honeypot_redirect",
        "session_invalidate"
      ]
    },
    "parameters": { "type": "object" },
    "status": {
      "type": "string",
      "enum": ["pending", "approved", "executing", "completed", "failed", "rolled_back"]
    },
    "requires_human_approval": { "type": "boolean" },
    "executed_at": { "type": ["string", "null"], "format": "date-time" },
    "result": { "type": "object" }
  },
  "additionalProperties": false
}
```

### A.5 HoneypotActivity

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://korisec.com/schemas/honeypot-activity.json",
  "title": "HoneypotActivity",
  "type": "object",
  "required": ["id", "timestamp", "source_agent", "correlation_id", "campaign_id", "honeypot_session_id"],
  "properties": {
    "id": { "type": "string", "format": "uuid" },
    "timestamp": { "type": "string", "format": "date-time" },
    "source_agent": { "type": "string" },
    "correlation_id": { "type": "string", "format": "uuid" },
    "tenant_id": { "type": "string" },
    "confidence": { "type": "number", "minimum": 0, "maximum": 1 },
    "version": { "type": "string" },
    "campaign_id": { "type": "string", "format": "uuid" },
    "honeypot_session_id": { "type": "string", "format": "uuid" },
    "original_ip": { "type": "string" },
    "actions_observed": { "type": "array", "items": { "type": "string" } },
    "canary_triggered": { "type": "boolean" },
    "notes": { "type": "string" }
  },
  "additionalProperties": false
}
```

### A.6 CodeContext (Phase 2)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://korisec.com/schemas/code-context.json",
  "title": "CodeContext",
  "type": "object",
  "required": ["id", "timestamp", "source_agent", "correlation_id", "query", "repository"],
  "properties": {
    "id": { "type": "string", "format": "uuid" },
    "timestamp": { "type": "string", "format": "date-time" },
    "source_agent": { "type": "string" },
    "correlation_id": { "type": "string", "format": "uuid" },
    "tenant_id": { "type": "string" },
    "confidence": { "type": "number", "minimum": 0, "maximum": 1 },
    "version": { "type": "string" },
    "query": { "type": "string" },
    "repository": { "type": "string" },
    "commit_sha": { "type": "string" },
    "relevant_files": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "path": { "type": "string" },
          "start_line": { "type": "integer" },
          "end_line": { "type": "integer" },
          "snippet": { "type": "string" },
          "symbols": { "type": "array", "items": { "type": "string" } }
        }
      }
    },
    "call_graph_summary": { "type": "string" },
    "related_configs": { "type": "array", "items": { "type": "string" } },
    "recent_changes": { "type": "array", "items": { "type": "object" } }
  },
  "additionalProperties": false
}
```

### A.7 VulnerabilityHypothesis (Phase 2)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://korisec.com/schemas/vulnerability-hypothesis.json",
  "title": "VulnerabilityHypothesis",
  "type": "object",
  "required": ["id", "timestamp", "source_agent", "correlation_id", "hypothesis_id", "campaign_id", "title", "confidence", "severity", "status"],
  "properties": {
    "id": { "type": "string", "format": "uuid" },
    "timestamp": { "type": "string", "format": "date-time" },
    "source_agent": { "type": "string" },
    "correlation_id": { "type": "string", "format": "uuid" },
    "tenant_id": { "type": "string" },
    "confidence": { "type": "number", "minimum": 0, "maximum": 1 },
    "version": { "type": "string" },
    "hypothesis_id": { "type": "string", "format": "uuid" },
    "campaign_id": { "type": "string", "format": "uuid" },
    "title": { "type": "string" },
    "description": { "type": "string" },
    "severity": { "type": "string", "enum": ["low", "medium", "high", "critical"] },
    "affected_endpoints": { "type": "array", "items": { "type": "string" } },
    "evidence": { "type": "object" },
    "suggested_fix_direction": { "type": "string" },
    "cwe_or_category": { "type": "string" },
    "status": { "type": "string", "enum": ["proposed", "confirmed", "rejected", "fixed"] }
  },
  "additionalProperties": false
}
```

### A.8 PatchProposal (Phase 2)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://korisec.com/schemas/patch-proposal.json",
  "title": "PatchProposal",
  "type": "object",
  "required": ["id", "timestamp", "source_agent", "correlation_id", "proposal_id", "hypothesis_id", "campaign_id", "title", "status"],
  "properties": {
    "id": { "type": "string", "format": "uuid" },
    "timestamp": { "type": "string", "format": "date-time" },
    "source_agent": { "type": "string" },
    "correlation_id": { "type": "string", "format": "uuid" },
    "tenant_id": { "type": "string" },
    "confidence": { "type": "number", "minimum": 0, "maximum": 1 },
    "version": { "type": "string" },
    "proposal_id": { "type": "string", "format": "uuid" },
    "hypothesis_id": { "type": "string", "format": "uuid" },
    "campaign_id": { "type": "string", "format": "uuid" },
    "title": { "type": "string" },
    "description": { "type": "string" },
    "branch_name": { "type": "string" },
    "files_changed": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "path": { "type": "string" },
          "diff": { "type": "string" },
          "change_type": { "type": "string", "enum": ["add", "modify", "delete"] }
        }
      }
    },
    "tests_added": {
      "type": "array",
      "items": {
        "type": "object",
        "properties": {
          "path": { "type": "string" },
          "description": { "type": "string" }
        }
      }
    },
    "risk_level": { "type": "string", "enum": ["low", "medium", "high", "critical"] },
    "requires_human_review": { "type": "boolean" },
    "status": {
      "type": "string",
      "enum": ["draft", "pr_opened", "ci_passed", "canary", "production", "rolled_back"]
    }
  },
  "additionalProperties": false
}
```

### A.9 DeploymentStatus (Phase 2)

```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "$id": "https://korisec.com/schemas/deployment-status.json",
  "title": "DeploymentStatus",
  "type": "object",
  "required": ["id", "timestamp", "source_agent", "correlation_id", "proposal_id"],
  "properties": {
    "id": { "type": "string", "format": "uuid" },
    "timestamp": { "type": "string", "format": "date-time" },
    "source_agent": { "type": "string" },
    "correlation_id": { "type": "string", "format": "uuid" },
    "tenant_id": { "type": "string" },
    "confidence": { "type": "number", "minimum": 0, "maximum": 1 },
    "version": { "type": "string" },
    "proposal_id": { "type": "string", "format": "uuid" },
    "pr_url": { "type": "string", "format": "uri" },
    "ci_status": { "type": "string", "enum": ["pending", "success", "failure"] },
    "canary_status": { "type": "string", "enum": ["not_started", "running", "healthy", "unhealthy"] },
    "production_status": { "type": "string", "enum": ["not_deployed", "deployed", "rolled_back"] },
    "metrics_after_deploy": { "type": "object" },
    "rollback_reason": { "type": ["string", "null"] }
  },
  "additionalProperties": false
}
```

---

*This document is the authoritative product and engineering plan for the KoriSec Defense Agentic Swarm (korisec.com). Implementation should follow [§19](#19-monorepo-and-repository-layout), expose [§20](#20-control-plane-api-surface), and meet [§21](#21-threat-model--securing-korisec) before production use. Schema files live under `schemas/` matching the `$id` URLs in Appendix A.*