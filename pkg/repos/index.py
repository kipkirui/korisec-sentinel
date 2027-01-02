"""Shallow clone used to confirm the tenant can read a linked repository."""

from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path
from typing import Optional

from pkg.repos.github import authenticated_clone_url


def index_repository(clone_url: str, token: Optional[str], branch: str = "main") -> dict:
    work = Path(tempfile.mkdtemp(prefix="korisec-repo-"))
    dest = work / "src"
    auth_url = authenticated_clone_url(clone_url, token)
    env = os.environ.copy()
    env["GIT_TERMINAL_PROMPT"] = "0"
    try:
        proc = subprocess.run(
            ["git", "clone", "--depth", "1", "--branch", branch, auth_url, str(dest)],
            capture_output=True,
            text=True,
            timeout=60,
            env=env,
        )
        if proc.returncode != 0:
            if dest.exists():
                subprocess.run(["rm", "-rf", str(dest)], check=False)
            proc = subprocess.run(
                ["git", "clone", "--depth", "1", auth_url, str(dest)],
                capture_output=True,
                text=True,
                timeout=60,
                env=env,
            )
        if proc.returncode != 0:
            err = (proc.stderr or proc.stdout or "git clone failed").strip()
            if token:
                err = err.replace(token, "***")
            raise RuntimeError(err[-400:])
        files = sum(1 for path in dest.rglob("*") if path.is_file())
        return {"ok": True, "files": files, "branch": branch}
    finally:
        subprocess.run(["rm", "-rf", str(work)], check=False)
