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