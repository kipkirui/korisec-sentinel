"""schema-publish — push JSON Schemas to the docs site (§19.5).

Reads all schemas from ``schemas/`` and publishes them to the configured
docs site (korisec.com/schemas/). Schemas are versioned: minor bumps for
additive fields, major for breaking changes (§19.5).

Usage:

    SCHEMA_PUBLISH_URL=https://korisec.com/schemas/ \
    SCHEMA_PUBLISH_TOKEN=... \
    python tools/schema-publish/publish.py
"""

from __future__ import annotations

import json
import os
from pathlib import Path

import httpx

SCHEMA_DIR = Path(__file__).resolve().parents[2] / "schemas"


def load_schemas(schema_dir: Path = SCHEMA_DIR) -> dict[str, dict]:
    """Load all JSON Schema files from the schemas directory."""
    schemas: dict[str, dict] = {}
    for path in sorted(schema_dir.glob("*.json")):
        with path.open("r", encoding="utf-8") as f:
            schema = json.load(f)
        schema_id = schema.get("$id", path.name)
        schemas[schema_id] = schema
    return schemas


def publish_schema(
    url: str,
    token: str,
    schema_id: str,
    schema: dict,
    dry_run: bool = False,
) -> int:
    """Publish a single schema to the docs site. Returns HTTP status.

    ``schema_id`` is the canonical absolute ``$id`` (e.g.
    ``https://korisec.com/schemas/attack-campaign.json``). The path is the
    basename so it works regardless of how the base URL is configured.
    """
    path = schema_id.rstrip("/").rsplit("/", 1)[-1]
    full_url = f"{url}{path}"
    if dry_run:
        print(f"[dry-run] would PUT {full_url}")
        return 200
    headers = {
        "Content-Type": "application/json",
        "Authorization": f"Bearer {token}",
    }
    resp = httpx.put(full_url, json=schema, headers=headers, timeout=30.0)
    print(f"PUT {path} -> {resp.status_code}")
    return resp.status_code


def main() -> int:
    url = os.getenv("SCHEMA_PUBLISH_URL", "https://korisec.com/schemas/").rstrip("/") + "/"
    token = os.getenv("SCHEMA_PUBLISH_TOKEN", "")
    dry_run = os.getenv("SCHEMA_PUBLISH_DRY_RUN", "false").lower() == "true"

    if not token and not dry_run:
        print("SCHEMA_PUBLISH_TOKEN not set; running in dry-run mode.")
        dry_run = True

    schemas = load_schemas()
    print(f"Loaded {len(schemas)} schema(s) from {SCHEMA_DIR}")

    failures = 0
    for schema_id, schema in schemas.items():
        try:
            status = publish_schema(url, token, schema_id, schema, dry_run=dry_run)
            if status not in (200, 201, 204):
                failures += 1
        except Exception as exc:  # pragma: no cover - network errors
            print(f"failed to publish {schema_id}: {exc}")
            failures += 1

    if failures:
        print(f"{failures} schema(s) failed to publish")
        return 1
    print("All schemas published")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
