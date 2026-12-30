# Configuration

KoriSec is configured through `korisec.yaml` (§19.4). Copy
`korisec.yaml.example` to `korisec.yaml` and adjust for your environment.

## Top-level keys

| Key | Description |
|-----|-------------|
| `profile` | compose \| kubernetes \| air-gapped |
| `repos` | Repos KoriSec protects (Sentinel indexes, Patcher works in sandbox) |
| `integrations` | WAF, identity, forge, notify providers |
| `llm` | LLM router + failover configuration |
| `policy` | Policy engine files + hot reload |
| `bus` | Event bus provider (redis_streams \| nats) |
| `state` | State store (postgres) |
| `agents` | Enabled agent roles |
| `observability` | OTel endpoint, audit export, SIEM forwarding |
| `secrets` | Env var names for secrets (never inline values) |

## LLM router (§12)

```yaml
llm:
  router: custom
  preferred: western
  failover:
    - chinese
    - local
  providers:
    western: [openai, anthropic, gemini]
    chinese: [qwen, deepseek, glm, yi]
    local: [ollama]
```

Failover order: Western → Chinese → Local. Red-team / deep-hypothesis tasks
require explicit policy consent for `security_analysis + unconstrained` tags.

## Policy (§13)

Policy files define autonomy per action type per environment:

```yaml
rules:
  - action_type: ip_block
    environment: prod
    autonomy: request_approval
    max_scope: "/24"
  - action_type: rate_limit_update
    environment: "*"
    autonomy: auto
fight_mode:
  enabled: false
  pre_approved: [ip_block, rate_limit_update]
```

## Observability (§16)

OpenTelemetry traces per agent task; metrics for MTTD, MTTC, MTTR; append-only
audit log exportable as NDJSON for SIEM forwarding.
