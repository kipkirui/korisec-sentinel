"""Local Flask static server for KoriSec SaaS front-end (marketing, auth, dashboard).

Usage:
    pip install -r requirements-dev.txt
    python dev_server.py

Default: http://127.0.0.1:9091
"""

from __future__ import annotations

import mimetypes
import os
from pathlib import Path

from flask import Flask, Response, abort, send_file

SAAS_ROOT = Path(__file__).resolve().parent
PORT = int(os.environ.get("KORISEC_SAAS_PORT", "9091"))
HOST = os.environ.get("KORISEC_SAAS_HOST", "127.0.0.1")

# Pages that must exist for a healthy marketing site (verified on startup).
REQUIRED_PATHS = [
    "landing/index.html",
    "docs/index.html",
    "deploy/index.html",
    "privacy.html",
    "terms.html",
    "auth/login.html",
    "auth/signup.html",
    "auth/forgot-password.html",
    "dashboard/index.html",
    "assets/favicon.png",
    "assets/vector/default-monochrome-black.svg",
]

app = Flask(__name__)


def _resolve(url_path: str) -> Path | None:
    url_path = (url_path or "").lstrip("/")
    if url_path == "":
        return SAAS_ROOT / "landing" / "index.html"

    candidates = [
        SAAS_ROOT / url_path,
        SAAS_ROOT / f"{url_path}.html",
        SAAS_ROOT / url_path / "index.html",
    ]
    for path in candidates:
        if path.is_file():
            return path
    return None


def _verify_required() -> None:
    missing = [p for p in REQUIRED_PATHS if not (SAAS_ROOT / p).is_file()]
    if missing:
        raise SystemExit(
            "Missing required SaaS files:\n  - " + "\n  - ".join(missing)
        )


@app.route("/", defaults={"url_path": ""})
@app.route("/<path:url_path>")
def serve(url_path: str) -> Response:
    path = _resolve(url_path)
    if path is None:
        abort(404)
    mime, _ = mimetypes.guess_type(str(path))
    return send_file(path, mimetype=mime or "application/octet-stream")


@app.get("/_health")
def health():
    return {"ok": True, "root": str(SAAS_ROOT)}


if __name__ == "__main__":
    _verify_required()
    print(f"KoriSec SaaS dev server → http://{HOST}:{PORT}")
    print("Routes: /, /docs/, /deploy/, /auth/login, /dashboard/, /privacy.html, /terms.html")
    app.run(host=HOST, port=PORT, debug=True)