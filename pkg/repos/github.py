"""GitHub authentication and repository listing for private code access."""

from __future__ import annotations

import os
import time
from typing import Any, Optional
from urllib.parse import urlencode, urlparse

import httpx

GITHUB_API = os.getenv("GITHUB_API_URL", "https://api.github.com").rstrip("/")
APP_ID = os.getenv("GITHUB_APP_ID", "").strip()
APP_SLUG = os.getenv("GITHUB_APP_SLUG", "").strip()
APP_PRIVATE_KEY = os.getenv("GITHUB_APP_PRIVATE_KEY", "").replace("\\n", "\n").strip()
OAUTH_SCOPES = "repo read:org"


def oauth_client_id() -> str:
    return os.getenv("GITHUB_CLIENT_ID", "").strip()


def oauth_client_secret() -> str:
    return os.getenv("GITHUB_CLIENT_SECRET", "").strip()


def oauth_redirect_uri() -> str:
    return os.getenv(
        "GITHUB_REDIRECT_URI",
        "https://api.korisec.com/repos/github/oauth/callback",
    ).strip()


def github_app_configured() -> bool:
    return bool(APP_ID and APP_SLUG and APP_PRIVATE_KEY)


def github_app_slug() -> str:
    return os.getenv("GITHUB_APP_SLUG", "").strip()


def github_oauth_configured() -> bool:
    return bool(oauth_client_id() and oauth_client_secret())


def build_oauth_authorize_url(state: str) -> str:
    # Login with GitHub must use the OAuth authorize URL. The GitHub App install
    # page does not return an OAuth code, so the callback cannot store access.
    # App install is a separate step and requires GITHUB_APP_PRIVATE_KEY.
    if not github_oauth_configured() and github_app_configured():
        return app_install_url(state) or ""
    params = {
        "client_id": oauth_client_id(),
        "redirect_uri": oauth_redirect_uri(),
        "scope": OAUTH_SCOPES,
        "state": state,
        "allow_signup": "true",
    }
    return f"https://github.com/login/oauth/authorize?{urlencode(params)}"


def exchange_oauth_code(code: str) -> dict[str, Any]:
    resp = httpx.post(
        "https://github.com/login/oauth/access_token",
        headers={"Accept": "application/json", "User-Agent": "KoriSec-Cloud"},
        data={
            "client_id": oauth_client_id(),
            "client_secret": oauth_client_secret(),
            "code": code,
            "redirect_uri": oauth_redirect_uri(),
        },
        timeout=15.0,
    )
    if resp.status_code >= 400:
        raise ValueError("GitHub login failed")
    data = resp.json() or {}
    if data.get("error") or not data.get("access_token"):
        raise ValueError(data.get("error_description") or "GitHub login did not return an access token")
    return data


def refresh_oauth_token(refresh_token: str) -> dict[str, Any]:
    resp = httpx.post(
        "https://github.com/login/oauth/access_token",
        headers={"Accept": "application/json", "User-Agent": "KoriSec-Cloud"},
        data={
            "client_id": oauth_client_id(),
            "client_secret": oauth_client_secret(),
            "grant_type": "refresh_token",
            "refresh_token": refresh_token,
        },
        timeout=15.0,
    )
    if resp.status_code >= 400:
        raise ValueError("GitHub login expired")
    data = resp.json() or {}
    if data.get("error") or not data.get("access_token"):
        raise ValueError(data.get("error_description") or "GitHub login expired")
    return data


def parse_github_repo(url: str) -> tuple[str, str]:
    raw = url.strip()
    if raw.endswith(".git"):
        raw = raw[:-4]
    if raw.startswith("git@github.com:"):
        path = raw.split(":", 1)[1]
    else:
        parsed = urlparse(raw if "://" in raw else f"https://{raw}")
        if parsed.netloc.lower() not in {"github.com", "www.github.com"}:
            raise ValueError("repository URL must be on github.com")
        path = parsed.path.lstrip("/")
    parts = [p for p in path.split("/") if p]
    if len(parts) < 2:
        raise ValueError("repository URL must include owner and name")
    return parts[0], parts[1]


def repo_https_url(owner: str, name: str) -> str:
    return f"https://github.com/{owner}/{name}"


def _headers(token: str) -> dict[str, str]:
    return {
        "Accept": "application/vnd.github+json",
        "Authorization": f"Bearer {token}",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "KoriSec-Cloud",
    }


def verify_token(token: str) -> dict[str, Any]:
    token = token.strip()
    if not token:
        raise ValueError("GitHub token is required")
    try:
        resp = httpx.get(f"{GITHUB_API}/user", headers=_headers(token), timeout=12.0)
    except httpx.RequestError as exc:
        raise ValueError(f"could not reach GitHub: {exc}") from exc
    if resp.status_code == 401:
        raise ValueError("GitHub rejected that token")
    if resp.status_code >= 400:
        raise ValueError(f"GitHub token check failed ({resp.status_code})")
    data = resp.json()
    scopes = resp.headers.get("X-OAuth-Scopes", "")
    return {
        "login": data.get("login"),
        "id": data.get("id"),
        "scopes": [s.strip() for s in scopes.split(",") if s.strip()],
    }


def _public_repo_item(item: dict[str, Any]) -> dict[str, Any]:
    owner = (item.get("owner") or {}).get("login") or ""
    name = item.get("name") or ""
    return {
        "owner": owner,
        "name": name,
        "full_name": item.get("full_name") or f"{owner}/{name}",
        "private": bool(item.get("private")),
        "default_branch": item.get("default_branch") or "main",
        "html_url": item.get("html_url"),
        "clone_url": item.get("clone_url") or repo_https_url(owner, name),
    }


def list_accessible_repos(token: str, *, limit: int = 100) -> list[dict[str, Any]]:
    repos: list[dict[str, Any]] = []
    seen: set[str] = set()
    page = 1
    user_list_ok = True
    while user_list_ok and len(repos) < limit and page <= 3:
        resp = httpx.get(
            f"{GITHUB_API}/user/repos",
            headers=_headers(token),
            params={
                "per_page": 100,
                "page": page,
                "affiliation": "owner,collaborator,organization_member",
                "sort": "updated",
            },
            timeout=15.0,
        )
        if resp.status_code >= 400:
            user_list_ok = False
            break
        batch = resp.json() or []
        if not batch:
            break
        for item in batch:
            public = _public_repo_item(item)
            if public["full_name"] in seen:
                continue
            seen.add(public["full_name"])
            repos.append(public)
            if len(repos) >= limit:
                break
        page += 1
    if len(repos) < limit:
        inst = httpx.get(
            f"{GITHUB_API}/user/installations",
            headers=_headers(token),
            params={"per_page": 100},
            timeout=15.0,
        )
        if inst.status_code < 400:
            for installation in (inst.json() or {}).get("installations") or []:
                inst_id = installation.get("id")
                if not inst_id:
                    continue
                page = 1
                while len(repos) < limit and page <= 3:
                    listed = httpx.get(
                        f"{GITHUB_API}/user/installations/{inst_id}/repositories",
                        headers=_headers(token),
                        params={"per_page": 100, "page": page},
                        timeout=15.0,
                    )
                    if listed.status_code >= 400:
                        break
                    batch = (listed.json() or {}).get("repositories") or []
                    if not batch:
                        break
                    for item in batch:
                        public = _public_repo_item(item)
                        if public["full_name"] in seen:
                            continue
                        seen.add(public["full_name"])
                        repos.append(public)
                        if len(repos) >= limit:
                            break
                    page += 1
    if not repos and not user_list_ok:
        raise ValueError("could not list GitHub repositories")
    return repos


def get_repo(token: str, owner: str, name: str) -> dict[str, Any]:
    resp = httpx.get(
        f"{GITHUB_API}/repos/{owner}/{name}",
        headers=_headers(token),
        timeout=12.0,
    )
    if resp.status_code == 404:
        raise ValueError("GitHub cannot see that repository with the connected token")
    if resp.status_code >= 400:
        raise ValueError(f"GitHub repository lookup failed ({resp.status_code})")
    item = resp.json()
    return {
        "owner": (item.get("owner") or {}).get("login") or owner,
        "name": item.get("name") or name,
        "full_name": item.get("full_name") or f"{owner}/{name}",
        "private": bool(item.get("private")),
        "default_branch": item.get("default_branch") or "main",
        "clone_url": item.get("clone_url") or repo_https_url(owner, name),
        "html_url": item.get("html_url"),
    }


def authenticated_clone_url(clone_url: str, token: Optional[str]) -> str:
    if not token:
        return clone_url
    if clone_url.startswith("https://github.com/"):
        return clone_url.replace("https://", f"https://x-access-token:{token}@", 1)
    return clone_url


def app_install_url(state: str) -> Optional[str]:
    if not github_app_configured():
        return None
    return f"https://github.com/apps/{APP_SLUG}/installations/new?state={state}"


def app_jwt() -> str:
    if not github_app_configured():
        raise RuntimeError("GitHub App is not configured")
    import jwt

    now = int(time.time())
    return jwt.encode(
        {"iat": now - 60, "exp": now + 540, "iss": APP_ID},
        APP_PRIVATE_KEY,
        algorithm="RS256",
    )


def installation_token(installation_id: str) -> str:
    resp = httpx.post(
        f"{GITHUB_API}/app/installations/{installation_id}/access_tokens",
        headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {app_jwt()}",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "KoriSec-Cloud",
        },
        timeout=12.0,
    )
    if resp.status_code >= 400:
        raise ValueError("could not mint a GitHub App installation token")
    token = (resp.json() or {}).get("token")
    if not token:
        raise ValueError("GitHub App installation token missing")
    return token
