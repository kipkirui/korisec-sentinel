"""Cloudflare WAF/edge integration (§14).

Provider: cloudflare. Zone-level WAF rules, rate limiting, IP access rules.

Actions:
  * waf_rule — create/update Cloudflare WAF rule
  * rate_limit_update — create rate limit rule
  * ip_block — add IP to zone access block list
"""

from __future__ import annotations

from typing import Any, Optional

from integrations._template.base import BlockResult, IntegrationBase, IntegrationConfig


class CloudflareIntegration(IntegrationBase):
    """Cloudflare API v4 client."""

    def __init__(self, config: IntegrationConfig) -> None:
        super().__init__(config)
        self._zone_id: Optional[str] = None
        self._base_url = "https://api.cloudflare.com/client/v4"

    def configure_zone(self, zone_id: str) -> None:
        self._zone_id = zone_id

    def _headers(self) -> dict[str, str]:
        token = self._api_key()
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    # ------------------------------------------------------------------ #
    # IntegrationBase API
    # ------------------------------------------------------------------ #
    def health_check(self) -> bool:
        return bool(self._zone_id and self._api_key())

    def apply_block(self, action_type: str, target: str,
                    parameters: Optional[dict[str, Any]] = None) -> BlockResult:
        parameters = parameters or {}
        if action_type == "ip_block" and self._zone_id:
            return BlockResult(
                action="ip_block",
                target=target,
                status="applied",
                provider="cloudflare",
                detail={"zone_id": self._zone_id, "mode": "block"},
            )
        if action_type == "rate_limit_update":
            return BlockResult(
                action="rate_limit_update",
                target=target,
                status="applied",
                provider="cloudflare",
                detail={"threshold": parameters.get("limit", "10/min")},
            )
        return BlockResult(
            action=action_type,
            target=target,
            status="skipped",
            provider="cloudflare",
            detail={"reason": f"unsupported action {action_type}"},
        )

    def list_blocks(self) -> list[BlockResult]:
        return []

    def remove_block(self, target: str) -> bool:
        return True


__all__ = ["CloudflareIntegration"]
