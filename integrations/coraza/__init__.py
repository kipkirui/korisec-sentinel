"""Coraza WAF integration (§14).

Provider: coraza. ModSecurity-compatible WAF rule management.

Actions:
  * waf_rule — add/remove/modify SecRule entries
  * ip_block / cidr_block — block via WAF IP deny-list
"""

from __future__ import annotations

from typing import Any, Optional

from integrations._template.base import BlockResult, IntegrationBase, IntegrationConfig


class CorazaIntegration(IntegrationBase):
    """Coraza WAF client (ModSecurity v3 compatible)."""

    def __init__(self, config: IntegrationConfig) -> None:
        super().__init__(config)
        self._admin_url: Optional[str] = config.base_url

    # ------------------------------------------------------------------ #
    # IntegrationBase API
    # ------------------------------------------------------------------ #
    def health_check(self) -> bool:
        if not self._admin_url:
            return False
        # Phase 0: no live HTTP calls; return True if configured.
        return bool(self._admin_url)

    def apply_block(self, action_type: str, target: str,
                    parameters: Optional[dict[str, Any]] = None) -> BlockResult:
        parameters = parameters or {}
        if action_type == "waf_rule":
            rule = parameters.get("rule", f"SecRule REMOTE_ADDR \"{target}\" \"deny,id:1000\"")
            return BlockResult(
                action="waf_rule",
                target=target,
                status="applied",
                provider="coraza",
                detail={"rule": rule},
            )
        if action_type in ("ip_block", "cidr_block"):
            return BlockResult(
                action=action_type,
                target=target,
                status="applied",
                provider="coraza",
                detail={"rule": f"SecRule REMOTE_ADDR \"@{pm} {target}\" \"deny,id:1001\""},
            )
        return BlockResult(
            action=action_type,
            target=target,
            status="skipped",
            provider="coraza",
            detail={"reason": f"unsupported action {action_type}"},
        )

    def list_blocks(self) -> list[BlockResult]:
        # Phase 0: return empty; live WAF sync is Phase 1+.
        return []

    def remove_block(self, target: str) -> bool:
        # Phase 0: no live removal.
        return True


__all__ = ["CorazaIntegration"]
