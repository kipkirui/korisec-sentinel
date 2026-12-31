"""API key authentication (§20 auth, §13.6 secrets).

Validates Bearer API keys against a configured key store. Keys are scoped
(automation vs operator) and checked on every mutating request. Secrets are
never stored in code — they come from env vars or an external vault.
"""

from __future__ import annotations

import os
import secrets
from typing import Optional

from pkg.auth.env_secrets import read_secret


class APIKey:
    """A single scoped API key."""

    def __init__(
        self,
        key: str,
        scopes: list[str],
        label: str = "",
        tenant_id: str | None = None,
    ) -> None:
        self.key = key
        self.scopes = set(scopes)
        self.label = label
        self.tenant_id = tenant_id

    def has_scope(self, scope: str) -> bool:
        return scope in self.scopes or "*" in self.scopes


class APIKeyStore:
    """In-memory API key store seeded from environment variables.

    Phase 0: keys are read from ``KORISEC_API_KEY`` and a comma-separated
    ``KORISEC_API_KEYS`` list. Phase 1 integrates with an external vault
    or OIDC-backed key issuance.
    """

    def __init__(self) -> None:
        self._keys: dict[str, APIKey] = {}
        self._load_from_env()

    def _load_from_env(self) -> None:
        # Primary operator key (full scope).
        primary = read_secret("KORISEC_API_KEY")
        if primary:
            self._keys[primary] = APIKey(primary, ["*"], "operator")

        # Additional automation keys (comma-separated).
        extra = os.getenv("KORISEC_API_KEYS", "")
        for idx, raw in enumerate(extra.split(",")):
            raw = raw.strip()
            if not raw:
                continue
            # Format: key:scope1|scope2[:tenant_id] or just key (defaults to automation).
            parts = raw.split(":")
            key = parts[0]
            tenant_id = parts[2].strip() if len(parts) >= 3 and parts[2].strip() else None
            scopes = parts[1].split("|") if len(parts) > 1 else ["automation"]
            self._keys[key] = APIKey(key, scopes, f"automation-{idx}", tenant_id=tenant_id)

    def lookup(self, key: str) -> Optional[APIKey]:
        return self._keys.get(key)

    @classmethod
    def from_env(cls) -> "APIKeyStore":
        return cls()


def constant_time_compare(a: str, b: str) -> bool:
    """Constant-time string comparison to prevent timing attacks."""
    return secrets.compare_digest(a, b)


__all__ = ["APIKey", "APIKeyStore", "constant_time_compare"]
