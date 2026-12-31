# Hosted models (Cloud + AI) — security & metering

## Principles

1. **Platform API key never leaves the server** — `OPENROUTER_API_KEY` / `KORISEC_PLATFORM_LLM_API_KEY` is read from env/secrets only inside `pkg.llm.hosted_gateway`. It is not stored in `llm_providers.json`, not returned from any HTTP API, and not listed as a user-connectable `openrouter` env row when `KORISEC_CLOUD_MODE=true`.

2. **Plan gate** — Only tenants on the **managed** (`Cloud + AI`) plan pass `hosted_models_enabled()`. Everyone else must connect their own providers in the dashboard.

3. **Meter before / account after (audited)**
   - `POST /llm/hosted/authorize` — quota check; on denial writes a `denied` event with `deny_reason` + returns **429** JSON `{ message, audit: { summary, recent_denials, top_consumers } }`.
   - `POST /llm/usage/report` — record inference with `service`, `action_id`, `campaign_id`, `correlation_id`, tokens.
   - `GET /llm/usage` — monthly summary + top consumers.
   - `GET /llm/usage/events` — filter by `service`, `event_type`, `action_id`, `campaign_id`, `date_from`, `date_to`.
   - `GET /llm/usage/services` — distinct services for UI filters.
   - Dashboard: **Usage audit** (`/dashboard/usage.html`).

4. **Abuse response** — When limits are exceeded, the tenant is **blocked** for hosted routing (`blocked` + `block_reason` on usage summary). Operators can clear blocks in Phase 1 admin tooling; Phase 0 uses env tuning or process restart for in-memory ledger.

## Agent integration (workers)

```text
1. POST /llm/hosted/authorize  {
     tenant_id, estimated_tokens, model,
     service, action_id, campaign_id, correlation_id
   }

2. Worker infers server-side (platform key never returned).

3. POST /llm/usage/report  {
     tenant_id, tokens_in, tokens_out, model,
     service, action_id, campaign_id, correlation_id
   }
```

**Automation keys:** `KORISEC_API_KEYS=key:automation:tenant_id_hex` binds a worker key to one tenant.

**Postgres tables:** `korisec_llm_usage_events`, `korisec_llm_usage_state` (auto-created when `KORISEC_DB_DSN` is set).

## Environment

| Variable | Default | Purpose |
|----------|---------|---------|
| `KORISEC_CLOUD_MODE` | `false` | Hide platform env providers from shared store |
| `KORISEC_PLATFORM_LLM_API_KEY` | — | Preferred operator key (falls back to `OPENROUTER_API_KEY`) |
| `KORISEC_HOSTED_MONTHLY_TOKEN_LIMIT` | `3000000` | Included tokens / month |
| `KORISEC_HOSTED_DAILY_REQUEST_LIMIT` | `5000` | Burst cap / day |
| `KORISEC_HOSTED_RPM_LIMIT` | `60` | Requests per minute |
| `KORISEC_HOSTED_MAX_REQUEST_TOKENS` | `100000` | Reject oversized single calls |

## Operational playbook

- **Cost spike:** lower monthly limit; identify tenants via usage summary; move heavy user to BYOK Cloud plan.
- **Scraping / token farming:** RPM + daily caps; suspend subscription; set `blocked` (admin API Phase 1).
- **Key rotation:** update env secret and restart control plane — customers never had the old key.