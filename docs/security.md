# Security

KoriSec is a high-privilege automation system. Review the threat model,
guardrails, and kill-switch procedure before production use (§13, §21).

## Non-negotiable guardrails (§13.1)

- Strict allow-list of tools and actions per agent role
- Human-in-the-loop for production deploys, mass blocking, destructive ops
- Immutable audit log of decisions, prompts (configurable redaction), actions
- Circuit breakers on swarm action rate
- Sandboxed execution for generated patches and tests
- Kill switch — freeze all autonomous actions immediately

## Fight Mode (§13.2)

Explicit operator mode (or auto-trigger when severity ≥ threshold):

- Higher parallelism caps
- Pre-approved block lists apply faster
- Code investigation auto-starts on high-confidence probing campaigns
- Time-bounded; reverts to normal policy unless extended with approval

## Kill switch (§21.5)

```bash
# Freeze all autonomous actions
korisec kill-switch on

# Resume (requires admin)
korisec kill-switch off
```

The kill switch persists `killed` in the DB; agents check every loop.
Recovery supports optional dual control (`KILL_SWITCH_REQUIRE_TWO_PERSON`).

## Threat model summary (§21)

| Asset | Risk | Mitigation |
|-------|------|------------|
| Policy + Fight Mode state | Over/under-blocking | Allow-list + dual approval |
| Integration credentials | Key theft | Env/vault, minimum scope, rotation |
| Event bus + ingest | Poisoned input | HMAC/mTLS, schema validation |
| Patcher git credentials | Malicious PR | Sandbox branch, tests, CI, human review |
| Audit log integrity | Tampering | Append-only, hash chain, WORM option |
| LLM prompts/responses | PII/code leak | Redaction, local-model mode |

## Secrets

Never commit secrets to git. Provide via:
- Docker/Kubernetes secrets
- External vault
- Environment variables (`KORISEC_API_KEY`, `KORISEC_POSTGRES_PASSWORD`, etc.)

## Phase gates (§21.7)

| Phase | Gate |
|-------|------|
| 0 | All API routes authenticated; schemas validate bus messages |
| 1 | Ingest auth; policy engine blocks disallowed actions; audit complete |
| 2 | Patcher cannot escape sandbox; no direct push; CI gate enforced |
| 3 | Red-team network isolation; multi-tenant key separation |
| 4 | External audit findings triaged; Helm hardening defaults |
