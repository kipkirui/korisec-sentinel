# korisec-cli — operator CLI

Export `KORISEC_API_KEY` and `KORISEC_API_BASE`, then:

```bash
pip install -e tools/korisec-cli

korisec status
korisec campaigns
korisec actions --status pending
korisec approve <action-id> --comment "Confirmed OTP swarm"
korisec fight-mode on --duration 120 --reason "critical campaign"
korisec kill-switch on
```

See `project_plan.md` §9.3 (human interface) and §20 (control plane API).