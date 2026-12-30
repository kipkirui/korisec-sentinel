# Red-team fixtures (§10.3, §18)

Synthetic attack traces used to validate KoriSec defenses before they reach
production. These model the §4 reference scenario (Christmas incident pattern).

## Fixtures

| File | Scenario | Tactics |
|------|----------|---------|
| `distributed_otp_guessing.json` | 1,400+ IPs, Tor + residential proxies, OTP endpoints | distributed_otp_guessing, ip_rotation, tor_anonymized, residential_proxy |
| `vpn_firewall_bypass.json` | New VPN exit rotating to bypass blocks | firewall_bypass, vpn_rotation, ip_rotation |
| `endpoint_probing.json` | Focused probing of /auth/verify-otp and /login | endpoint_probing, logic_flaw |
| `residential_proxy_wave.json` | 500+ residential proxy IPs | residential_proxy, ip_rotation, distributed_ips |

## Format

Each fixture is a JSON array of `RawEvent`-shaped objects
(`schemas/raw-event.json`):

```json
[
  {
    "event_type": "AuthAttempt",
    "normalized": {
      "endpoint": "/auth/verify-otp",
      "method": "POST",
      "ip": "203.0.113.45",
      "is_tor": true,
      "success": false,
      "status_code": 401,
      "timestamp_observed": "2026-12-25T02:00:00Z"
    }
  }
]
```

## Usage

Replay fixtures against a local KoriSec instance to validate detection and
blocking:

```bash
# Replay a fixture through the ingest API
for event in $(jq -c '.[]' tests/redteam-fixtures/distributed_otp_guessing.json); do
  curl -s -X POST http://localhost:8081/events \
    -H "Authorization: Bearer $KORISEC_API_KEY" \
    -H "Content-Type: application/json" \
    -d "$event"
done
```

## Status

Fixture files are a Phase 3+ placeholder. Add traces as new attack patterns
are observed in the wild.