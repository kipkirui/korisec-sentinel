#!/usr/bin/env python3
"""Smoke-test a local Docker Compose deployment."""

from __future__ import annotations

import json
import os
import sys
import urllib.error
import urllib.request
from pathlib import Path


def _get(url: str, headers: dict | None = None) -> tuple[int, dict]:
    req = urllib.request.Request(url, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        body = e.read().decode()
        try:
            data = json.loads(body)
        except json.JSONDecodeError:
            data = {"detail": body}
        return e.code, data


def _post(url: str, body: dict, headers: dict | None = None) -> tuple[int, dict]:
    data = json.dumps(body).encode()
    h = {"Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(url, data=data, headers=h, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        raw = e.read().decode()
        try:
            parsed = json.loads(raw)
        except json.JSONDecodeError:
            parsed = {"detail": raw}
        return e.code, parsed


def main() -> int:
    base = os.getenv("KORISEC_API_BASE", "http://127.0.0.1:18080").rstrip("/")
    secrets = Path(__file__).resolve().parents[1] / "deploy" / "docker-compose" / ".secrets"
    api_key_path = secrets / "korisec_api_key"
    api_key = ""
    if api_key_path.is_file():
        api_key = api_key_path.read_text(encoding="utf-8").strip()
    if not api_key:
        api_key = os.getenv("KORISEC_API_KEY", "")

    failed = 0

    def check(name: str, ok: bool, detail: str = "") -> None:
        nonlocal failed
        mark = "OK" if ok else "FAIL"
        print(f"  [{mark}] {name}" + (f" — {detail}" if detail else ""))
        if not ok:
            failed += 1

    print(f"Smoke test @ {base}\n")

    code, health = _get(f"{base}/health")
    check("GET /health", code == 200 and health.get("status") == "ok", str(health))

    code, ready = _get(f"{base}/ready")
    check("GET /ready", code == 200, str(ready))

    code, ver = _get(f"{base}/version")
    check("GET /version", code == 200 and "version" in ver, ver.get("version", ""))

    email = f"smoke-{os.getpid()}@local.test"
    code, signup = _post(f"{base}/auth/signup", {"email": email, "password": "smoke-test-pass-1"})
    check("POST /auth/signup", code == 201 and "access_token" in signup, email)

    token = signup.get("access_token", "")
    auth = {"Authorization": f"Bearer {token}"} if token else {}
    code, me = _get(f"{base}/auth/me", auth)
    check("GET /auth/me", code == 200 and me.get("email") == email, me.get("email", ""))

    if api_key:
        op = {"Authorization": f"Bearer {api_key}"}
        code, providers = _get(f"{base}/llm/providers", op)
        check(
            "GET /llm/providers",
            code == 200 and "providers" in providers,
            f"http={code} count={len(providers.get('providers', []))}",
        )
        code, campaigns = _get(f"{base}/campaigns", op)
        check("GET /campaigns", code == 200, f"count={campaigns.get('count')}")
    else:
        check("operator API key", False, "set KORISEC_API_KEY or run bootstrap_secrets.py")

    ingest_port = os.getenv("KORISEC_INGEST_PORT", "18081")
    code, ing = _get(f"http://127.0.0.1:{ingest_port}/health")
    check("ingest GET /health", code == 200)

    ui_port = os.getenv("KORISEC_UI_PORT", "8088")
    try:
        req = urllib.request.Request(f"http://127.0.0.1:{ui_port}/")
        with urllib.request.urlopen(req, timeout=15) as resp:
            ui_ok = resp.status == 200 and b"KoriSec" in resp.read()
        check("UI GET /", ui_ok)
        code, ui_health = _get(f"http://127.0.0.1:{ui_port}/health")
        check("UI proxy GET /health", code == 200 and ui_health.get("status") == "ok", str(ui_health))
    except Exception as exc:
        check("UI GET /", False, str(exc))

    print()
    if failed:
        print(f"{failed} check(s) failed.")
        return 1
    print("All smoke checks passed.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())