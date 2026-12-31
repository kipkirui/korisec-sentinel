#!/usr/bin/env python3
"""Generate self-hosted secrets locally (no SaaS account required).

Usage:
  python tools/bootstrap_secrets.py
  python tools/bootstrap_secrets.py --secrets-dir deploy/docker-compose/.secrets
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from pkg.auth.bootstrap import bootstrap_secrets_dir  # noqa: E402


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
    pg_pass = written.get("korisec_postgres_password", "")
    if pg_pass and (not env_path.exists() or args.overwrite):
        example = compose_dir / ".env.example"
        template = example.read_text(encoding="utf-8") if example.is_file() else ""
        if "KORISEC_POSTGRES_PASSWORD=" in template:
            lines = []
            for line in template.splitlines():
                if line.startswith("KORISEC_POSTGRES_PASSWORD="):
                    lines.append(f"KORISEC_POSTGRES_PASSWORD={pg_pass}")
                else:
                    lines.append(line)
            env_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    elif pg_pass and env_path.is_file() and "KORISEC_CONTROL_PLANE_PORT=" not in env_path.read_text(encoding="utf-8"):
        with env_path.open("a", encoding="utf-8") as f:
            f.write("\nKORISEC_CONTROL_PLANE_PORT=18080\nKORISEC_INGEST_PORT=18081\nKORISEC_UI_PORT=8088\n")
            print(f"Wrote {env_path} (Postgres password synced with .secrets/)\n")

    print("Secrets written (save these — they are not sent to KoriSec Cloud):\n")
    for name, value in written.items():
        if name == "openrouter_api_key":
            continue
        print(f"  {name}: {value[:12]}…" if len(value) > 16 else f"  {name}: {value}")
    print("\nNext:")
    print("  1. docker compose up (control plane reads *_FILE paths from .secrets/)")
    print("  2. Optional: set OPENROUTER_API_KEY in .env for one-key LLM access")
    print("  3. Create a dashboard user via /auth/signup or KORISEC_BOOTSTRAP_ADMIN_* env")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())