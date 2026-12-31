#!/usr/bin/env python3
"""Export cloud/ to a standalone private repository directory."""

from __future__ import annotations

import argparse
import shutil
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
CLOUD = REPO / "cloud"
PRIVATE_CLOUD_REPO = "https://github.com/kipkirui/korisec-cloud"
VERSION = (REPO / "VERSION").read_text().strip() if (REPO / "VERSION").is_file() else "0.0.0"


def main() -> int:
    if not CLOUD.is_dir():
        print(
            f"cloud/ is not in the engine repo (expected after open-core split).\n"
            f"Develop and push UI in the private repo: {PRIVATE_CLOUD_REPO}",
            file=__import__("sys").stderr,
        )
        return 1
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--target", type=Path, required=True, help="Output directory (created if missing)")
    parser.add_argument("--force", action="store_true", help="Remove existing target contents first")
    args = parser.parse_args()
    target: Path = args.target.resolve()

    target.mkdir(parents=True, exist_ok=True)
    if any(target.iterdir()):
        if not args.force:
            print(f"target not empty: {target} (use --force)")
            return 1
        for entry in list(target.iterdir()):
            if entry.name == ".git":
                continue
            if entry.is_dir():
                shutil.rmtree(entry, ignore_errors=True)
            else:
                try:
                    entry.unlink()
                except OSError:
                    pass

    for entry in CLOUD.iterdir():
        dest = target / entry.name
        if entry.is_dir():
            shutil.copytree(entry, dest, dirs_exist_ok=True)
        else:
            shutil.copy2(entry, dest)

    pin_file = target / "ENGINE_PIN.md"
    pin_file.write_text(
        f"# Engine pin\n\n"
        f"Deploy control plane image / chart at engine version **{VERSION}**.\n\n"
        f"```bash\n"
        f"git submodule add https://github.com/korisec/korisec.git engine\n"
        f"cd engine && git checkout v{VERSION}\n"
        f"```\n",
        encoding="utf-8",
    )
    print(f"exported {CLOUD} -> {target}")
    print(f"wrote {pin_file}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())