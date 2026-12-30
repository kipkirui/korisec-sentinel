# Playbooks

Playbooks are bundled detection + response packs (§10.3, §14). They map attack
tactics (§4 reference scenario) to detection rules and automated response
actions.

## Default playbooks

| File | Tactics | Severity |
|------|---------|----------|
| `distributed-otp-guessing.yaml` | distributed_otp_guessing, ip_rotation, tor_anonymized, residential_proxy, vpn_rotation | high |
| `firewall-bypass-vpn.yaml` | firewall_bypass, vpn_rotation, ip_rotation | critical |
| `endpoint-probing.yaml` | endpoint_probing, logic_flaw | medium |
| `residential-proxy-wave.yaml` | residential_proxy, ip_rotation, distributed_ips | high |

## Format

Each playbook is a YAML file with these fields:

| Field | Description |
|-------|-------------|
| `playbook_id` | Unique identifier |
| `name` | Human-readable name |
| `version` | Playbook version |
| `description` | What it detects |
| `tactics` | List of attack tactics matched |
| `severity` | low \| medium \| high \| critical |
| `detection` | Condition (AND/OR) + field rules + window |
| `response` | Actions to take (action_type, parameters, autonomy) |
| `human_approval_required` | Whether blocks need approval |
| `fight_mode_auto_approve` | Actions auto-approved in Fight Mode |

## Detection rules

Rules reference fields on the `AttackCampaign` object
(`schemas/attack-campaign.json`):

- `indicators.unique_ips` — count of distinct IPs
- `indicators.tor_percentage` — fraction of Tor traffic
- `indicators.residential_percentage` — fraction of residential proxy traffic
- `tactics` — list of detected tactics
- `indicators.targeted_endpoints` — endpoints being probed

## Response autonomy

Each response action has an `autonomy` level (§13):

- `auto` — execute without human approval
- `request_approval` — enter pending queue for operator approve/deny

Broad or high-impact blocks (e.g. CIDR blocks) require approval by default.
In Fight Mode, listed actions are pre-approved up to their scope caps.

## Adding a playbook

1. Create `playbooks/<name>.yaml` following the format above.
2. The Playbook Curator agent (§10.3) loads playbooks at startup.
3. Learned packs from successful defenses are also written here
   (`playbook.updates` bus topic).

## Example: distributed OTP guessing

See `playbooks/distributed-otp-guessing.yaml` — rate-limits `/auth/verify-otp`
to 5/min, redirects high-risk Tor traffic to honeypots, and requires approval
for broad IP blocks.
