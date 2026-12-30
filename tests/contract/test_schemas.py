"""Contract tests: validate all Appendix A JSON Schemas are valid Draft 2020-12.

This is the §21.7 Phase 0 security gate: "schemas validate bus messages".
"""

from __future__ import annotations

import glob
import json
import os

import jsonschema
import pytest

SCHEMA_DIR = os.path.join(os.path.dirname(__file__), "..", "..", "schemas")


def _schema_files():
    return sorted(glob.glob(os.path.join(SCHEMA_DIR, "*.json")))


@pytest.mark.parametrize("path", _schema_files())
def test_schema_is_valid_draft_2020_12(path):
    with open(path, "r", encoding="utf-8") as f:
        schema = json.load(f)
    # Must be a well-formed Draft 2020-12 schema.
    jsonschema.Draft202012Validator.check_schema(schema)
    assert schema.get("$id"), f"{path}: missing $id"
    assert schema.get("title"), f"{path}: missing title"
    assert schema.get("additionalProperties") is False, (
        f"{path}: should forbid additionalProperties"
    )


@pytest.mark.parametrize("path", _schema_files())
def test_schema_has_required_common_fields(path):
    with open(path, "r", encoding="utf-8") as f:
        schema = json.load(f)
    # All KoriSec schemas extend CommonMetadata.
    props = schema.get("properties", {})
    required = set(schema.get("required", []))
    for field in ("id", "timestamp", "source_agent", "correlation_id"):
        assert field in props, f"{path}: missing {field} in properties"
        assert field in required, f"{path}: {field} not required"


def test_schema_ids_match_filenames():
    """Each schema file's $id slug should match its filename."""
    for path in _schema_files():
        with open(path, "r", encoding="utf-8") as f:
            schema = json.load(f)
        schema_id = schema.get("$id", "")
        slug = schema_id.rsplit("/", 1)[-1].replace(".json", "")
        expected = os.path.basename(path).replace(".json", "")
        assert slug == expected, (
            f"{path}: $id slug '{slug}' doesn't match filename '{expected}'"
        )
