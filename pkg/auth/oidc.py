"""OIDC helpers (§20 auth: OIDC session cookie for UI).

Phase 0 stub — Phase 1 wires a real OIDC provider (Keycloak, Auth0, …) and
issues short-lived session cookies for the web dashboard.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Optional


@dataclass
class OIDCConfig:
    issuer: str
    client_id: str
    client_secret: str
    authorization_endpoint: str
    token_endpoint: str
    userinfo_endpoint: str
    jwks_uri: str
    redirect_uri: str


@dataclass
class OIDCUser:
    sub: str
    email: Optional[str] = None
    name: Optional[str] = None
    roles: list[str] = None  # type: ignore[assignment]

    def __post_init__(self):
        if self.roles is None:
            self.roles = []


class OIDCClient:
    """Minimal OIDC client stub. Phase 1: implement full authorization code flow."""

    def __init__(self, config: OIDCConfig) -> None:
        self.config = config

    def authorize_url(self, state: str, nonce: str) -> str:
        """Return the OIDC authorization URL (not implemented in Phase 0)."""
        raise NotImplementedError("OIDC authorization code flow is Phase 1")

    def validate_token(self, token: str) -> Optional[OIDCUser]:
        """Validate an OIDC ID token / session cookie (not implemented in Phase 0)."""
        raise NotImplementedError("OIDC token validation is Phase 1")


__all__ = ["OIDCConfig", "OIDCUser", "OIDCClient"]
