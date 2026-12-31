# Cloud subscription setup (operators)

KoriSec Cloud checkout uses the same subscription integration as the legacy SaaS under `old-saas/korisec.com/app/`, adapted for SOC plans:

| Plan ID | Price (USD) | Meaning |
|---------|-------------|---------|
| `cloud` | $49/mo | Customer brings model API keys |
| `managed` | $99/mo | Platform routes inference via server-side platform key (see engine `docs/hosted-llm.md`) |

Dashboard and marketing copy never name the payment processor.

## Environment

Run the control plane with the **Cloud compose overlay** (`cloud/docker-compose.cloud.yml`) or set:

- `KORISEC_CLOUD_COMMERCE=true` (on when `KORISEC_CLOUD_MODE=true`)
- `PAYSTACK_SECRET_KEY`, `PAYSTACK_PUBLIC_KEY`
- `PAYSTACK_CALLBACK_URL` — e.g. `https://app.example.com/dashboard/billing-callback.html`
- `PAYSTACK_CURRENCY` — default `USD` for v2 Cloud
- Plan codes: `PAYSTACK_PLAN_CLOUD_{TEST|LIVE}`, `PAYSTACK_PLAN_MANAGED_{TEST|LIVE}`, plus `_ANNUAL_` variants

Create plans (from engine repo root):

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