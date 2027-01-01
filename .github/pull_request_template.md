## Summary

<!-- What changed and why? -->

## Test plan

- [ ] `pytest tests/` (with Postgres + Redis if integration tests touched)
- [ ] `python tools/smoke_deploy.py` (if deploy/control-plane changed)
- [ ] Schema/docs updated if APIs or events changed

## Security

- [ ] No secrets, keys, or real `.env` values in the diff
- [ ] Threat model / guardrails considered for automation or policy changes ([§21](project_plan.md#21-threat-model--securing-korisec))