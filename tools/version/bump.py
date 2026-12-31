#!/usr/bin/env python3
"""Bump the KoriSec version across the OSS repo.

Usage:
    python tools/version/bump.py <new-version>
    python tools/version/bump.py --patch   # 0.1.0 -> 0.1.1
    python tools/version/bump.py --minor   # 0.1.0 -> 0.2.0
    python tools/version/bump.py --major   # 0.1.0 -> 1.0.0

Updates:
    VERSION                      (single source of truth)
    pkg/core/__init__.py         (__version__)
    services/control-plane/main.py (FastAPI version)
    services/ingest/main.py      (FastAPI version)
    deploy/helm/korisec/Chart.yaml (version + appVersion)
    deploy/helm/korisec/values.yaml (global + per-component imageTag)
    tools/korisec-cli/pyproject.toml (project version)

The private Cloud repo (korisec-cloud) consumes this repo's images/chart and
pins its own korisec imageTag/chart version — it is NOT updated by this script.
See docs/versioning.md for the two-repo contract.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

VERSION_FILE = REPO / "VERSION"
CORE_INIT = REPO / "pkg" / "core" / "__init__.py"
CP_MAIN = REPO / "services" / "control-plane" / "main.py"
INGEST_MAIN = REPO / "services" / "ingest" / "main.py"
CHART_YAML = REPO / "deploy" / "helm" / "korisec" / "Chart.yaml"
VALUES_YAML = REPO / "deploy" / "helm" / "korisec" / "values.yaml"
CLI_PYPROJECT = REPO / "tools" / "korisec-cli" / "pyproject.toml"
def _cloud_saas_root() -> Path | None:
    for rel in ("cloud/saas", "saas"):
        root = REPO / rel
        if (root / "shared" / "js").is_dir():
            return root
    return None


CLOUD_SAAS = _cloud_saas_root()
SAAS_VERSION_JS = (CLOUD_SAAS / "shared" / "js" / "version.js") if CLOUD_SAAS else None
SAAS_DASHBOARD = (CLOUD_SAAS / "dashboard") if CLOUD_SAAS else None

SEMVER_RE = re.compile(r"^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?(?:\+[0-9A-Za-z.-]+)?$")


def parse(ver: str) -> tuple[int, int, int, str | None]:
    m = SEMVER_RE.match(ver.strip())
    if not m:
        raise ValueError(f"not a semver: {ver!r}")
    return int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4)


def fmt(major: int, minor: int, patch: int, pre: str | None) -> str:
    v = f"{major}.{minor}.{patch}"
    return f"{v}-{pre}" if pre else v


def bump(ver: str, kind: str) -> str:
    major, minor, patch, pre = parse(ver)
    if kind == "major":
        return fmt(major + 1, 0, 0, None)
    if kind == "minor":
        return fmt(major, minor + 1, 0, None)
    if kind == "patch":
        return fmt(major, minor, patch + 1, None)
    raise ValueError(f"unknown bump kind: {kind!r}")


def replace_in_file(path: Path, pattern: str, repl: str, count: int = 1) -> None:
    text = path.read_text()
    new_text, n = re.subn(pattern, repl, text, count=count)
    if n == 0:
        raise RuntimeError(f"pattern not found in {path}: {pattern!r}")
    path.write_text(new_text)


def set_version(new: str) -> None:
    replace_in_file(VERSION_FILE, r"^\d+\.\d+\.\d+.*$", new, count=1)
    replace_in_file(CORE_INIT, r'__version__ = "[^"]+"', f'__version__ = "{new}"')
    replace_in_file(CP_MAIN, r'version="[^"]+"', f'version="{new}"')
    replace_in_file(INGEST_MAIN, r'version="[^"]+"', f'version="{new}"')
    replace_in_file(CHART_YAML, r"(?m)^version: \S+", f"version: {new}")
    replace_in_file(CHART_YAML, r'(?m)^appVersion: "\S+"', f'appVersion: "{new}"')
    replace_in_file(CLI_PYPROJECT, r'^version = "[^"]+"', f'version = "{new}"')
    # values.yaml: global + all per-component imageTag lines
    replace_in_file(VALUES_YAML, r'^  imageTag: "[^"]+"$', f'  imageTag: "{new}"', count=0)

    if SAAS_VERSION_JS is not None and SAAS_DASHBOARD is not None:
        SAAS_VERSION_JS.parent.mkdir(parents=True, exist_ok=True)
        SAAS_VERSION_JS.write_text(
            "/** Synced by tools/version/bump.py from repo VERSION — do not edit by hand. */\n"
            f'export const KORISEC_VERSION = "{new}";\n'
        )
    if SAAS_DASHBOARD is not None and SAAS_DASHBOARD.is_dir():
        for html in SAAS_DASHBOARD.glob("*.html"):
            text = html.read_text()
            new_text = text
            new_text = re.sub(
                r'href="/shared/css/design-tokens\.css(?:\?v=[^"]+)?"',
                f'href="/shared/css/design-tokens.css?v={new}"',
                new_text,
            )
            new_text = re.sub(
                r'href="/shared/css/korisec-ui\.css(?:\?v=[^"]+)?"',
                f'href="/shared/css/korisec-ui.css?v={new}"',
                new_text,
            )
            new_text = re.sub(
                r'href="/dashboard/css/dash\.css(?:\?v=[^"]+)?"',
                f'href="/dashboard/css/dash.css?v={new}"',
                new_text,
            )
            if new_text != text:
                html.write_text(new_text)


def main(argv: list[str]) -> int:
    if len(argv) < 2:
        print(__doc__)
        return 1

    current = VERSION_FILE.read_text().strip()
    arg = argv[1]

    if arg in ("--major", "--minor", "--patch"):
        new = bump(current, arg.lstrip("-"))
    elif SEMVER_RE.match(arg):
        new = arg
    else:
        print(f"invalid version or bump kind: {arg!r}", file=sys.stderr)
        return 1

    print(f"bumping {current} -> {new}")
    set_version(new)
    print(f"done: {new}")
    print(
        "\nNext: git commit, tag v{new}, push. Then bump the korisec imageTag/chart "
        "pin in the private korisec-cloud repo and deploy."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv))
