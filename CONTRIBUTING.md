# Contributing to KoriSec

Thank you for helping improve the KoriSec defense engine. This repository contains the **open-source, self-hostable** core only. The hosted KoriSec Cloud product UI lives in a separate repository and is not required to contribute here.

## Before you start

- Read the [README](README.md) and [installation guide](docs/install.md).
- Security-sensitive changes must align with [docs/security.md](docs/security.md) and [project_plan.md §21](project_plan.md#21-threat-model--securing-korisec).
- By contributing, you agree that your contributions are licensed under the [Apache License 2.0](LICENSE).

## Development setup

**Requirements:** Python 3.11+, Docker and Docker Compose for integration tests and local stacks, Git.

```bash
git clone https://github.com/kipkirui/korisec-sentinel.git
cd korisec-sentinel
python -m venv .venv
# Windows: .venv\Scripts\activate
# Linux/macOS: source .venv/bin/activate
pip install -r requirements-dev.txt
```

Run the stack locally:

```bash
cd deploy/docker-compose
cp .env.example .env
python3 ../../tools/bootstrap_secrets.py
docker compose up -d --build
python3 ../../tools/smoke_deploy.py
```

Control plane API (example `.env`): `http://localhost:18080`. Engine UI: `http://localhost:8088` (or ports from `.env`).

## Tests

CI runs the same suite as below (Postgres + Redis required for some tests):

```bash
export KORISEC_DB_DSN=postgres://korisec:korisec@localhost:5432/korisec?sslmode=disable
export KORISEC_REDIS_URL=redis://localhost:6379/0
pytest tests/
```

Contract / schema tests:

```bash
pip install jsonschema pytest
pytest tests/contract/
```

## Pull requests

1. Fork and create a branch from `master` (e.g. `fix/ingest-timeout`, `feat/policy-rule`).
2. Keep changes focused; match existing style and module boundaries ([§19](project_plan.md#19-monorepo-and-repository-layout)).
3. Add or update tests when behavior changes.
4. Do **not** commit secrets, `.env`, or `deploy/docker-compose/.secrets/`.
5. Open a PR with a clear description and test notes.

We use [GitHub pull requests](https://github.com/kipkirui/korisec-sentinel/pulls) for review.

## Reporting bugs and features

Use [GitHub Issues](https://github.com/kipkirui/korisec-sentinel/issues). For security vulnerabilities, see [SECURITY.md](SECURITY.md) — **do not** file public issues for security bugs.

## Code of conduct

This project follows the [Contributor Covenant](CODE_OF_CONDUCT.md). Please be respectful and constructive.

## Questions

- Documentation: [docs/](docs/)
- Architecture and roadmap: [project_plan.md](project_plan.md)
- Managed Cloud product: [korisec.com](https://korisec.com) (not supported via this repo’s issue tracker)