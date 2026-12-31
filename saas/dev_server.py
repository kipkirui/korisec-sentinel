"""Compat shim — runs the Cloud UI dev server from cloud/saas/."""

from __future__ import annotations

import runpy
import sys
from pathlib import Path

TARGET = Path(__file__).resolve().parent.parent / "cloud" / "saas" / "dev_server.py"
if not TARGET.is_file():
    print(f"Cloud UI not found at {TARGET}", file=sys.stderr)
    raise SystemExit(1)

runpy.run_path(str(TARGET), run_name="__main__")