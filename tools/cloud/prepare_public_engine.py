#!/usr/bin/env python3
"""List paths that must be removed before publishing the public engine repo."""

from __future__ import annotations

import argparse
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

DROP_PATHS = [
    "cloud",
    "saas",
    "old-saas",
]


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check",
        action="store_true",
        help="Exit 1 if any private paths exist (for CI guarding public releases)",
    )
    args = parser.parse_args()
    present = [p for p in DROP_PATHS if (REPO / p).exists()]
    print("Remove before public OSS publish:")
    for p in present or DROP_PATHS:
        flag = " (present)" if p in present else ""
        print(f"  - {p}{flag}")
    if args.check and present:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())