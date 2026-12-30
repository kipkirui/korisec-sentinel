"""GitHub forge integration (§14, §20.8).

Provider: github. Scope: PR create only (minimum privilege per §21.6).

Actions:
  * create_pull_request — open a security-fix PR from a PatchProposal
  * list_pull_requests  — list open security PRs
  * get_pull_request    — fetch PR status/URL

Secrets: GITHUB_PAT (scoped to repo:public_repo or repo, never admin).
"""

from __future__ import annotations

import os
from typing import Any, Optional

import httpx

from integrations._template.base import BlockResult, IntegrationBase, IntegrationConfig


class GitHubIntegration(IntegrationBase):
    """GitHub REST API v3 client for forge operations."""

    def __init__(self, config: IntegrationConfig) -> None:
        super().__init__(config)
        self._base_url = config.base_url or "https://api.github.com"
        self._owner: Optional[str] = None
        self._repo: Optional[str] = None

    # ------------------------------------------------------------------ #
    # Configuration
    # ------------------------------------------------------------------ #
    def configure_repo(self, owner: str, repo: str) -> None:
        self._owner = owner
        self._repo = repo

    def _headers(self) -> dict[str, str]:
        token = self._api_key()
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if token:
            headers["Authorization"] = f"Bearer {token}"
        return headers

    def _repo_path(self) -> str:
        if not self._owner or not self._repo:
            raise ValueError("repo not configured; call configure_repo(owner, repo)")
        return f"repos/{self._owner}/{self._repo}"

    # ------------------------------------------------------------------ #
    # IntegrationBase API
    # ------------------------------------------------------------------ #
    def health_check(self) -> bool:
        try:
            resp = httpx.get(
                f"{self._base_url}/user",
                headers=self._headers(),
                timeout=self.config.timeout_seconds,
            )
            return resp.status_code == 200
        except httpx.RequestError:
            return False

    def apply_block(self, action_type: str, target: str,
                    parameters: Optional[dict[str, Any]] = None) -> BlockResult:
        """GitHub is a forge provider, not a network blocker. Returns skipped."""
        return BlockResult(
            action=action_type,
            target=target,
            status="skipped",
            provider="github",
            detail={"reason": "github is a forge provider, not a WAF/firewall"},
        )

    def list_blocks(self) -> list[BlockResult]:
        return []

    def remove_block(self, target: str) -> bool:
        return False

    # ------------------------------------------------------------------ #
    # Forge operations
    # ------------------------------------------------------------------ #
    def create_pull_request(
        self,
        title: str,
        body: str,
        head: str,
        base: str = "main",
    ) -> dict[str, Any]:
        """Open a PR. Used by the deployment agent (§20.8)."""
        if not self._owner or not self._repo:
            raise ValueError("repo not configured")
        resp = httpx.post(
            f"{self._base_url}/{self._repo_path()}/pulls",
            headers=self._headers(),
            json={
                "title": title,
                "body": body,
                "head": head,
                "base": base,
            },
            timeout=self.config.timeout_seconds,
        )
        resp.raise_for_status()
        return resp.json()

    def list_pull_requests(self, state: str = "open") -> list[dict[str, Any]]:
        resp = httpx.get(
            f"{self._base_url}/{self._repo_path()}/pulls",
            headers=self._headers(),
            params={"state": state},
            timeout=self.config.timeout_seconds,
        )
        resp.raise_for_status()
        return resp.json()

    def get_pull_request(self, pr_number: int) -> dict[str, Any]:
        resp = httpx.get(
            f"{self._base_url}/{self._repo_path()}/pulls/{pr_number}",
            headers=self._headers(),
            timeout=self.config.timeout_seconds,
        )
        resp.raise_for_status()
        return resp.json()


__all__ = ["GitHubIntegration"]
