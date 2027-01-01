# Security policy

KoriSec automates high-privilege defense actions. Treat vulnerabilities in this project as **serious**.

## Supported versions

| Version | Supported |
|---------|-----------|
| `0.1.x` (current) | Yes |
| Older / unpinned | No |

Releases are tagged `vX.Y.Z` matching [VERSION](VERSION). Self-hosted operators should run a tagged release or commit they have reviewed.

## Reporting a vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

Report privately using one of:

1. **[GitHub Private vulnerability reporting](https://github.com/kipkirui/korisec-sentinel/security/advisories/new)** (preferred), or
2. Email **security@korisec.com** with:
   - Description and impact
   - Steps to reproduce
   - Affected component (control plane, ingest, agent, etc.)
   - Your suggested fix (if any)

We aim to acknowledge reports within **5 business days** and will coordinate disclosure after a fix is available.

## Hardening before production

Read [docs/security.md](docs/security.md) and [project_plan.md §21](project_plan.md#21-threat-model--securing-korisec): kill switch, Fight Mode, audit logging, secret handling (`KORISEC_ENFORCE_SECRETS`, encrypted LLM keys), and network isolation.

## Scope

- **In scope:** This repository (engine, agents, deploy assets, schemas).
- **Out of scope:** Third-party LLM providers, your cloud account misconfiguration, and the separate KoriSec Cloud hosted product (report via korisec.com support unless the bug is in engine code shared with self-host).