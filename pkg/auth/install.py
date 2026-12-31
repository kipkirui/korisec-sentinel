"""Validate self-hosted install secrets before serving traffic."""

from __future__ import annotations

import os

from pkg.auth.env_secrets import read_secret

_DEFAULT_JWT = "dev-jwt-secret-change-in-prod"
_DEV_DEFAULT_API = "ksec_dev_only_replace_me"


def _enforce() -> bool:
    profile = os.getenv("KORISEC_PROFILE", "").strip().lower()
    flag = os.getenv("KORISEC_ENFORCE_SECRETS", "").strip().lower()
    if flag in ("1", "true", "yes", "on"):
        return True
    if flag in ("0", "false", "no", "off"):
        return False
    return profile in ("production", "compose", "selfhosted")


def validate_install_secrets() -> None:
    """Fail fast when production-like profile uses bootstrap-insecure defaults."""
    if not _enforce():
        return

    api_key = read_secret("KORISEC_API_KEY")
    if not api_key:
        raise RuntimeError(
            "KORISEC_API_KEY (or KORISEC_API_KEY_FILE) is required for this profile. "
            "Run: python -m tools.bootstrap_secrets or korisec bootstrap"
        )

    jwt = read_secret("KORISEC_JWT_SECRET", default=_DEFAULT_JWT)
    if not jwt or jwt == _DEFAULT_JWT:
        raise RuntimeError(
            "Set KORISEC_JWT_SECRET or KORISEC_JWT_SECRET_FILE to a locally generated value "
            "(not the dev default). Run: python -m tools.bootstrap_secrets"
        )

    if api_key == _DEV_DEFAULT_API:
        raise RuntimeError(
            "Replace the example KORISEC_API_KEY with a locally generated operator token "
            "(korisec bootstrap)."
        )

    if not read_secret("LLM_ROUTER_MASTER_KEY"):
        raise RuntimeError(
            "LLM_ROUTER_MASTER_KEY (or _FILE) is required in this profile so customer LLM keys "
            "encrypt at rest. Run: python -m tools.bootstrap_secrets"
        )


__all__ = ["validate_install_secrets"]