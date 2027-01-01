#!/usr/bin/env python3
"""Generate self-hosted secrets locally (no SaaS account required).

Usage:
  python tools/bootstrap_secrets.py
  python tools/bootstrap_secrets.py --secrets-dir deploy/docker-compose/.secrets
"""

from __future__ import annotations

import argparse
import importlib.util
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

# Load helpers without importing pkg.auth (that package pulls FastAPI).
_bootstrap_path = _REPO_ROOT / "pkg" / "auth" / "bootstrap.py"
_spec = importlib.util.spec_from_file_location("korisec_bootstrap", _bootstrap_path)
_bootstrap = importlib.util.module_from_spec(_spec)
assert _spec.loader is not None
_spec.loader.exec_module(_bootstrap)
bootstrap_secrets_dir = _bootstrap.bootstrap_secrets_dir


def main() -> int:
    parser = argparse.ArgumentParser(description="Generate KoriSec self-hosted secrets")
    parser.add_argument(
        "--secrets-dir",
        type=Path,
        default=_REPO_ROOT / "deploy" / "docker-compose" / ".secrets",
        help="Directory for secret files (default: deploy/docker-compose/.secrets)",
    )
    parser.add_argument("--overwrite", action="store_true", help="Replace existing secret files")
    args = parser.parse_args()

    written = bootstrap_secrets_dir(args.secrets_dir, overwrite=args.overwrite)

    compose_dir = args.secrets_dir.parent
    env_path = compose_dir / ".env"
    example = compose_dir / ".env.example"
    pg_pass = written.get("korisec_postgres_password", "")
    if not env_path.exists() and example.is_file():
        env_path.write_text(example.read_text(encoding="utf-8"), encoding="utf-8")
    if pg_pass and env_path.is_file():
        lines = []
        found = False
        for line in env_path.read_text(encoding="utf-8").splitlines():
            if line.startswith("KORISEC_POSTGRES_PASSWORD="):
                lines.append(f"KORISEC_POSTGRES_PASSWORD={pg_pass}")
                found = True
            else:
                lines.append(line)
        if not found:
            lines.append(f"KORISEC_POSTGRES_PASSWORD={pg_pass}")
        env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        print(f"Synced Postgres password into {env_path}")

    print("Secrets written (save these — they are not sent to KoriSec Cloud):\n")
    for name, value in written.items():
        if name == "openrouter_api_key":
            continue
        print(f"  {name}: {value[:12]}…" if len(value) > 16 else f"  {name}: {value}")
    print("\nNext:")
    print("  1. docker compose up -d --build  (control plane reads *_FILE paths from .secrets/)")
    print("  2. python3 ../../tools/smoke_deploy.py")
    print("  3. Optional: set OPENROUTER_API_KEY in .env, then recreate Compose")
    print("  4. Open the UI on KORISEC_UI_PORT (example: http://localhost:8088)")
    print("  5. Create a dashboard user via POST /auth/signup or KORISEC_BOOTSTRAP_ADMIN_*")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())