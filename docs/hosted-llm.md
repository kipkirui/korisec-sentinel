# Hosted models (Cloud + AI) — security & metering

## Principles

1. **Platform API key never leaves the server** — `OPENROUTER_API_KEY` / `KORISEC_PLATFORM_LLM_API_KEY` is read from env/secrets only inside `pkg.llm.hosted_gateway`. It is not stored in `llm_providers.json`, not returned from any HTTP API, and not listed as a user-connectable `openrouter` env row when `KORISEC_CLOUD_MODE=true`.

2. **Plan gate** — Only tenants on the **managed** (`Cloud + AI`) plan pass `hosted_models_enabled()`. Everyone else must connect their own providers in the dashboard.

3. **Meter before / account after**
   - `POST /llm/hosted/authorize` — quota check (monthly tokens, daily requests, RPM, max single request).
   - `POST /llm/usage/report` — agents record `tokens_in` / `tokens_out` after each call.
   - `GET /llm/usage` — dashboard view for the signed-in tenant.

4. **Abuse response** — When limits are exceeded, the tenant is **blocked** for hosted routing (`blocked` + `block_reason` on usage summary). Operators can clear blocks in Phase 1 admin tooling; Phase 0 uses env tuning or process restart for in-memory ledger.

## Agent integration (workers)

```text
1. POST /llm/hosted/authorize  { tenant_id, estimated_tokens, model }
   → { routing: { provider, model, base_url, auth: "platform" } }   # no key

2. Worker uses server-only helper hosted_gateway.server_authorization_header()
   OR calls OpenRouter from a sidecar that shares the control-plane secret mount.

3. POST /llm/usage/report  { tenant_id, tokens_in, tokens_out, model }
```

**Phase 1:** per-tenant automation API keys so `tenant_id` cannot be spoofed by arbitrary callers.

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