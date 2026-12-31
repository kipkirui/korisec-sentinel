# Cloud subscription setup (operators)

KoriSec Cloud checkout uses the same subscription integration as the legacy SaaS under `old-saas/korisec.com/app/`, adapted for SOC plans:

| Plan ID | Price (USD) | Meaning |
|---------|-------------|---------|
| `cloud` | $49/mo | Customer brings model API keys |
| `managed` | $99/mo | Platform routes inference via server-side platform key (see `docs/hosted-llm.md`) |

Dashboard and marketing copy never name the payment processor.

## Environment

Set on the **control plane** service:

- `PAYSTACK_SECRET_KEY`, `PAYSTACK_PUBLIC_KEY`
- `PAYSTACK_CALLBACK_URL` — e.g. `https://app.example.com/dashboard/billing-callback.html`
- `PAYSTACK_CURRENCY` — default `USD` for v2 Cloud
- Plan codes: `PAYSTACK_PLAN_CLOUD_{TEST|LIVE}`, `PAYSTACK_PLAN_MANAGED_{TEST|LIVE}`, plus `_ANNUAL_` variants

Create plans:

```bash
export PAYSTACK_SECRET_KEY=sk_test_…
python tools/billing/create_subscription_plans.py --interval both
```

Webhook: `POST /billing/webhook` with the provider signature header.

## API (dashboard JWT)

- `GET /billing/status`
- `POST /billing/checkout` `{ "plan": "cloud"|"managed", "interval": "monthly"|"annually" }`
- `GET /billing/verify?reference=…`
- `POST /billing/cancel`