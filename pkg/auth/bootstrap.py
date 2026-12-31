"""Local secret generation for self-hosted installs (no SaaS dependency)."""

from __future__ import annotations

import secrets
from pathlib import Path
from typing import Optional


OPERATOR_PREFIX = "ksec_op"
AUTOMATION_PREFIX = "ksec_auto"


def generate_operator_key() -> str:
    return f"{OPERATOR_PREFIX}_{secrets.token_urlsafe(32)}"


def generate_automation_key() -> str:
    return f"{AUTOMATION_PREFIX}_{secrets.token_urlsafe(32)}"


def generate_jwt_secret() -> str:
    return secrets.token_urlsafe(48)


def generate_router_master_key() -> str:
    return secrets.token_urlsafe(32)


def generate_postgres_password() -> str:
    return secrets.token_urlsafe(24)


def write_secret_file(path: Path, value: str, *, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(value.strip() + "\n", encoding="utf-8")
    try:
        path.chmod(mode)
    except OSError:
        pass


def bootstrap_secrets_dir(
    secrets_dir: Path,
    *,
    overwrite: bool = False,
) -> dict[str, str]:
    """Create operator API key, JWT secret, and LLM router master key files."""
    secrets_dir = secrets_dir.resolve()
    files = {
        "korisec_api_key": generate_operator_key(),
        "korisec_jwt_secret": generate_jwt_secret(),
        "llm_router_master_key": generate_router_master_key(),
        "korisec_postgres_password": generate_postgres_password(),
    }

    written: dict[str, str] = {}
    for filename, value in files.items():
        path = secrets_dir / filename
        if path.exists() and not overwrite and path.read_text(encoding="utf-8").strip():
            written[filename] = path.read_text(encoding="utf-8").strip()
            continue
        write_secret_file(path, value)
        written[filename] = value
    return written


__all__ = [
    "OPERATOR_PREFIX",
    "AUTOMATION_PREFIX",
    "generate_operator_key",
    "generate_automation_key",
    "generate_jwt_secret",
    "generate_router_master_key",
    "write_secret_file",
    "bootstrap_secrets_dir",
]