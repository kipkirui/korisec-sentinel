"""Integration plugin template (§14, §19.2).

All KoriSec integrations (WAF, IdP, forge, notify) implement this interface.
Plugins live under ``integrations/`` and are wired through ``korisec.yaml``.

Conventions:
  * One provider per subdirectory (cloudflare/, coraza/, github/, …)
  * Never store long-lived secrets in code — read from env/vault (§13.6)
  * All actions are idempotent where possible
  * Providers are behind a stable internal API (control plane §20)
"""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Optional


@dataclass
class IntegrationConfig:
    """Configuration for a single integration provider."""

    provider: str
    enabled: bool = False
    base_url: Optional[str] = None
    api_key_env: Optional[str] = None
    timeout_seconds: int = 10
    extra: dict[str, Any] = field(default_factory=dict)


@dataclass
class BlockResult:
    """Result of applying a network/application block."""

    action: str           # ip_block, cidr_block, rate_limit_update, waf_rule, …
    target: str           # IP, CIDR, endpoint, …
    status: str           # applied, pending, skipped, failed
    provider: str
    detail: dict[str, Any] = field(default_factory=dict)


class IntegrationBase(ABC):
    """Base class for all KoriSec integration plugins."""

    def __init__(self, config: IntegrationConfig) -> None:
        self.config = config
        self._api_key: Optional[str] = None

    # ------------------------------------------------------------------ #
    # Lifecycle
    # ------------------------------------------------------------------ #
    @abstractmethod
    def health_check(self) -> bool:
        """Return True if the provider is reachable and authenticated."""

    @abstractmethod
    def apply_block(self, action_type: str, target: str,
                    parameters: Optional[dict[str, Any]] = None) -> BlockResult:
        """Apply a block/action through the provider."""

    @abstractmethod
    def list_blocks(self) -> list[BlockResult]:
        """List currently active blocks from the provider."""

    @abstractmethod
    def remove_block(self, target: str) -> bool:
        """Remove a previously applied block. Returns True on success."""

    # ------------------------------------------------------------------ #
    # Helpers
    # ------------------------------------------------------------------ #
    def _api_key(self) -> Optional[str]:
        if self._api_key is None and self.config.api_key_env:
            import os
            self._api_key = os.getenv(self.config.api_key_env)
        return self._api_key

    def is_enabled(self) -> bool:
        return bool(self.config.enabled)


__all__ = [
    "IntegrationConfig",
    "BlockResult",
    "IntegrationBase",
]
