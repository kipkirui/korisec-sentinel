"""GitHub repository connections for private code context."""

from __future__ import annotations

import secrets
from typing import Optional

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import RedirectResponse
from pydantic import BaseModel, Field

from api.auth_deps import require_dashboard_user
from pkg.repos.github import (
    app_install_url,
    get_repo,
    build_oauth_authorize_url,
    exchange_oauth_code,
    github_app_configured,
    github_oauth_configured,
    list_accessible_repos,
    parse_github_repo,
    repo_https_url,
    verify_token,
)
from pkg.repos.index import index_repository
from pkg.repos.store import get_repo_store

router = APIRouter()
APP_BASE = "https://app.korisec.com"


class GitHubTokenBody(BaseModel):
    token: str = Field(min_length=8, max_length=255)


class RepoCreate(BaseModel):
    forge: str = "github"
    url: str = Field(min_length=3, max_length=500)
    branches: list[str] = Field(default_factory=lambda: ["main"])
    read_only: bool = True


def _tenant(user: dict) -> str:
    return str(user.get("tenant_id") or user["id"])


@router.get("")
async def list_repos(user: dict = Depends(require_dashboard_user)):
    store = get_repo_store()
    tenant = _tenant(user)
    return {
        "repos": store.list_repos(tenant),
        "github": store.github_status(tenant),
        "github_app_configured": github_app_configured(),
        "github_oauth_configured": github_oauth_configured(),
    }


@router.get("/github")
async def github_status(user: dict = Depends(require_dashboard_user)):
    store = get_repo_store()
    tenant = _tenant(user)
    status = store.github_status(tenant)
    available = []
    if status.get("connected"):
        token = store.github_token(tenant)
        if token:
            try:
                available = list_accessible_repos(token)
            except Exception as exc:
                status["error"] = str(exc)
    return {
        "github": status,
        "available": available,
        "github_app_configured": github_app_configured(),
        "github_oauth_configured": github_oauth_configured(),
        "install_url": None,
    }


@router.post("/github/oauth/start")
async def start_github_oauth(user: dict = Depends(require_dashboard_user)):
    if not github_oauth_configured():
        raise HTTPException(status_code=503, detail="GitHub login is not configured on this install yet.")
    state = secrets.token_urlsafe(24)
    get_repo_store().save_state(state, _tenant(user))
    return {"authorize_url": build_oauth_authorize_url(state)}


@router.get("/github/oauth/callback")
async def github_oauth_callback(
    code: Optional[str] = Query(default=None),
    state: Optional[str] = Query(default=None),
    error: Optional[str] = Query(default=None),
    installation_id: Optional[str] = Query(default=None),
):
    fail = f"{APP_BASE}/dashboard/repos.html?github=error"
    if error or not code or not state:
        return RedirectResponse(fail, status_code=302)
    tenant = get_repo_store().consume_state(state)
    if not tenant:
        return RedirectResponse(fail, status_code=302)
    try:
        tokens = exchange_oauth_code(code)
        identity = verify_token(tokens["access_token"])
    except Exception:
        return RedirectResponse(fail, status_code=302)
    scopes = [s.strip() for s in str(tokens.get("scope") or "").split(",") if s.strip()]
    get_repo_store().save_github_account(
        tenant,
        login=str(identity.get("login") or ""),
        token=tokens["access_token"],
        auth_type="oauth",
        installation_id=installation_id,
        scopes=scopes or identity.get("scopes") or [],
        refresh_token=tokens.get("refresh_token"),
        expires_in=int(tokens["expires_in"]) if tokens.get("expires_in") else None,
    )
    return RedirectResponse(f"{APP_BASE}/dashboard/repos.html?github=connected", status_code=302)


@router.post("/github/token")
async def connect_github_token(body: GitHubTokenBody, user: dict = Depends(require_dashboard_user)):
    try:
        identity = verify_token(body.token)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    status = get_repo_store().save_github_account(
        _tenant(user),
        login=str(identity.get("login") or ""),
        token=body.token.strip(),
        auth_type="token",
        scopes=identity.get("scopes") or [],
    )
    return {"github": status}


@router.post("/github/install")
async def start_github_app(user: dict = Depends(require_dashboard_user)):
    if not github_app_configured():
        raise HTTPException(
            status_code=503,
            detail="GitHub App is not configured on this install. Use Login with GitHub.",
        )
    state = secrets.token_urlsafe(24)
    get_repo_store().save_state(state, _tenant(user))
    return {"install_url": app_install_url(state)}


@router.get("/github/callback")
async def github_app_callback(
    installation_id: Optional[str] = Query(default=None),
    state: Optional[str] = Query(default=None),
):
    if not installation_id or not state:
        raise HTTPException(status_code=400, detail="missing installation_id or state")
    tenant = get_repo_store().consume_state(state)
    if not tenant:
        raise HTTPException(status_code=400, detail="GitHub install state is invalid or expired")
    from pkg.repos.github import installation_token

    try:
        token = installation_token(installation_id)
        identity = verify_token(token)
    except Exception as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    get_repo_store().save_github_account(
        tenant,
        login=str(identity.get("login") or "github-app"),
        token=None,
        auth_type="app",
        installation_id=installation_id,
    )
    return RedirectResponse(f"{APP_BASE}/dashboard/repos.html?github=connected", status_code=302)


@router.delete("/github")
async def disconnect_github(user: dict = Depends(require_dashboard_user)):
    get_repo_store().disconnect_github(_tenant(user))
    return {"disconnected": True}


@router.post("")
async def connect_repo(body: RepoCreate, user: dict = Depends(require_dashboard_user)):
    if body.forge != "github":
        raise HTTPException(status_code=400, detail="GitLab and Gitea connect later. Use GitHub for now.")
    store = get_repo_store()
    tenant = _tenant(user)
    token = store.github_token(tenant)
    try:
        owner, name = parse_github_repo(body.url)
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    meta = {
        "owner": owner,
        "name": name,
        "private": False,
        "default_branch": (body.branches or ["main"])[0],
        "clone_url": repo_https_url(owner, name),
    }
    if token:
        try:
            meta = get_repo(token, owner, name)
        except ValueError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    elif not body.url.startswith("https://github.com/"):
        raise HTTPException(status_code=400, detail="connect GitHub before adding a private repository")
    else:
        # Public clone probe without a token.
        try:
            index_repository(meta["clone_url"], None, meta["default_branch"])
        except Exception as exc:
            raise HTTPException(
                status_code=400,
                detail="this repository is private or unreachable. Connect GitHub first.",
            ) from exc
    branches = body.branches or [meta.get("default_branch") or "main"]
    repo = store.upsert_repo(
        tenant,
        url=repo_https_url(meta["owner"], meta["name"]),
        owner=meta["owner"],
        name=meta["name"],
        branches=branches,
        read_only=body.read_only,
        private=bool(meta.get("private")),
    )
    try:
        index_repository(meta["clone_url"], token, branches[0])
        store.mark_indexed(repo["repo_id"])
    except Exception as exc:
        store.mark_indexed(repo["repo_id"], error=str(exc)[:300])
        raise HTTPException(status_code=400, detail=f"connected, but clone failed: {exc}") from exc
    return {"repo": store.get_repo(tenant, repo["repo_id"])}


@router.post("/{repo_id}/rescan")
async def rescan_repo(repo_id: str, user: dict = Depends(require_dashboard_user)):
    store = get_repo_store()
    tenant = _tenant(user)
    repo = store.get_repo(tenant, repo_id)
    if repo is None:
        raise HTTPException(status_code=404, detail="repository not found")
    token = store.github_token(tenant)
    try:
        index_repository(repo["url"], token, (repo.get("branches") or ["main"])[0])
        store.mark_indexed(repo_id)
    except Exception as exc:
        store.mark_indexed(repo_id, error=str(exc)[:300])
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return {"repo": store.get_repo(tenant, repo_id)}


@router.delete("/{repo_id}")
async def delete_repo(repo_id: str, user: dict = Depends(require_dashboard_user)):
    if not get_repo_store().delete_repo(_tenant(user), repo_id):
        raise HTTPException(status_code=404, detail="repository not found")
    return {"deleted": True, "repo_id": repo_id}
