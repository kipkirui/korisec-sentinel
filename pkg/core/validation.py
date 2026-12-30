"""JSON Schema validation helpers for KoriSec bus messages.

Loads the canonical schemas from ``schemas/`` (Appendix A) and validates
incoming/outgoing objects against them. This is the Phase 0 security gate:
every message crossing the bus boundary must validate (§21.7).
"""

from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path
from typing import Any, Dict

import jsonschema

# The schemas directory lives two levels up from this package:
#   pkg/core/validation.py  ->  ../../schemas/
_SCHEMA_DIR = Path(__file__).resolve().parents[2] / "schemas"


class SchemaError(Exception):
    """Raised when a schema cannot be loaded or an instance fails validation."""


@lru_cache(maxsize=32)
def load_schema(name: str) -> Dict[str, Any]:
    """Load and compile a JSON Schema by file name (e.g. ``raw-event.json``).

    The compiled validator is cached so hot paths (ingest, bus publish) pay
    the parse cost only once.
    """
    path = _SCHEMA_DIR / name
    if not path.is_file():
        raise SchemaError(f"schema not found: {path}")
    with path.open("r", encoding="utf-8") as f:
        schema = json.load(f)
    # Validate the schema itself is a well-formed Draft 2020-12 schema.
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema)


def validate_instance(instance: Dict[str, Any], schema_name: str) -> Dict[str, Any]:
    """Validate ``instance`` against ``schema_name`` and return it on success.

    Raises :class:`SchemaError` with a human-readable message on failure.
    """
    validator = load_schema(schema_name)
    errors = sorted(validator.iter_errors(instance), key=lambda e: e.path)
    if errors:
        detail = "; ".join(
            f"{'/'.join(str(p) for p in e.path) or '<root>'}: {e.message}"
            for e in errors[:5]
        )
        raise SchemaError(f"validation failed for {schema_name}: {detail}")
    return instance
