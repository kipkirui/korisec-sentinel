"""Cloud dashboard auth — email/password, Turnstile, Google, and mailbox flows."""
from __future__ import annotations

import logging
import os
import secrets
from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from fastapi.responses import RedirectResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel

from api.auth_deps import require_dashboard_user
from pkg.auth.jwt_auth import (
    authenticate,
    consume_email_token,
    consume_oauth_code,
    create_user,
    delete_user_account,
    export_user_account,
    find_user_id_by_email,
    get_user_by_id,
    issue_token,
    mark_email_verified,
    set_password,
    store_email_token,
    store_oauth_code,
    upsert_google_user,
    verify_token,
)
from pkg.cloud_google import (
    build_google_auth_url,
    exchange_code_for_tokens,
    fetch_google_userinfo,
    google_configured,
    new_oauth_state,
)
from pkg.cloud_mail import send_password_reset_email, send_verification_email
from pkg.cloud_turnstile import public_turnstile_config, verify_turnstile
from pkg.core.commerce import cloud_commerce_enabled

logger = logging.getLogger("korisec.api.auth")
router = APIRouter()
_bearer = HTTPBearer(auto_error=False)

APP_BASE_URL = os.environ.get("APP_BASE_URL", "https://app.korisec.com").rstrip("/")
VERIFY_HOURS = 48
RESET_HOURS = 1


class SignupBody(BaseModel):
    email: str
    password: str
    turnstile_token: str | None = None


class LoginBody(BaseModel):
    email: str
    password: str
    turnstile_token: str | None = None


class ForgotBody(BaseModel):
    email: str
    turnstile_token: str | None = None


class ResetBody(BaseModel):
    token: str
    password: str


class OAuthExchangeBody(BaseModel):
    code: str


def _client_ip(request: Request) -> str | None:
    forwarded = request.headers.get("x-forwarded-for")
    if forwarded:
        return forwarded.split(",")[0].strip() or None
    if request.client and request.client.host:
        return request.client.host
    return None


async def _require_turnstile(request: Request, token: str | None) -> None:
    if not await verify_turnstile(token, _client_ip(request)):
        raise HTTPException(status_code=400, detail="Security check failed. Please try again.")


def _password_ok(password: str) -> bool:
    return len(password) >= 8 and any(c.isalpha() for c in password) and any(c.isdigit() for c in password)


@router.get("/config")
async def auth_config():
    cfg = public_turnstile_config()
    cfg["google_enabled"] = google_configured()
    return cfg


@router.get("/google/status")
async def google_status():
    return {"enabled": google_configured()}


@router.post("/signup", status_code=status.HTTP_201_CREATED)
async def signup(body: SignupBody, request: Request):
    await _require_turnstile(request, body.turnstile_token)
    email = (body.email or "").strip().lower()
    if not email or not body.password:
        raise HTTPException(status_code=400, detail="email and password required")
    if not _password_ok(body.password):
        raise HTTPException(
            status_code=400,
            detail="password must be at least 8 characters and include letters and numbers",
        )
    # Self-host installs have no mailbox requirement. Cloud still verifies email.
    self_hosted = not cloud_commerce_enabled()
    try:
        user = create_user(email, body.password, email_verified=self_hosted)
    except ValueError:
        raise HTTPException(status_code=409, detail="user already exists")
    if self_hosted:
        access = issue_token(user)
        return {
            "status": "ok",
            "user": user,
            "access_token": access,
            "token_type": "bearer",
        }
    token = secrets.token_urlsafe(32)
    store_email_token(user["id"], "verify", token, VERIFY_HOURS * 3600)
    try:
        send_verification_email(to=email, token=token)
    except Exception:
        logger.exception("verification email failed for %s", email)
    return {
        "status": "ok",
        "user": user,
        "message": "Check your email to verify your account",
        "email_verification_required": True,
    }


@router.post("/login")
async def login(body: LoginBody, request: Request):
    await _require_turnstile(request, body.turnstile_token)
    user = authenticate(body.email, body.password)
    if user is None:
        raise HTTPException(status_code=401, detail="invalid email or password")
    if cloud_commerce_enabled() and not user.get("email_verified"):
        raise HTTPException(
            status_code=403,
            detail="Verify your email before signing in. Check your inbox for the link.",
        )
    token = issue_token(user)
    return {"access_token": token, "token_type": "bearer", "user": user}


@router.get("/verify-email")
async def verify_email(token: str = Query(min_length=20, max_length=200)):
    user_id = consume_email_token(token, "verify")
    if not user_id:
        raise HTTPException(status_code=400, detail="Verification link is invalid or expired")
    user = mark_email_verified(user_id)
    if user is None:
        raise HTTPException(status_code=404, detail="account not found")
    access = issue_token(user)
    return {"status": "ok", "access_token": access, "token_type": "bearer", "user": user}


@router.post("/resend-verification")
async def resend_verification(body: ForgotBody, request: Request):
    await _require_turnstile(request, body.turnstile_token)
    email = (body.email or "").strip().lower()
    user_id = find_user_id_by_email(email)
    if user_id:
        user = get_user_by_id(user_id)
        if user and not user.get("email_verified"):
            token = secrets.token_urlsafe(32)
            store_email_token(user_id, "verify", token, VERIFY_HOURS * 3600)
            try:
                send_verification_email(to=email, token=token)
            except Exception:
                logger.exception("resend verification failed")
    return {"status": "ok", "message": "If that account exists, a verification email is on the way."}


@router.post("/forgot-password")
async def forgot_password(body: ForgotBody, request: Request):
    await _require_turnstile(request, body.turnstile_token)
    email = (body.email or "").strip().lower()
    user_id = find_user_id_by_email(email)
    if user_id:
        token = secrets.token_urlsafe(32)
        store_email_token(user_id, "reset", token, RESET_HOURS * 3600)
        try:
            send_password_reset_email(to=email, token=token)
        except Exception:
            logger.exception("password reset email failed")
    return {"status": "ok", "message": "If that account exists, a reset email is on the way."}


@router.post("/reset-password")
async def reset_password(body: ResetBody):
    if not _password_ok(body.password):
        raise HTTPException(
            status_code=400,
            detail="password must be at least 8 characters and include letters and numbers",
        )
    user_id = consume_email_token(body.token, "reset")
    if not user_id:
        raise HTTPException(status_code=400, detail="Reset link is invalid or expired")
    user = set_password(user_id, body.password)
    if user is None:
        raise HTTPException(status_code=404, detail="account not found")
    return {"status": "ok", "message": "Password updated. You can sign in now."}


@router.get("/google/start")
async def google_start():
    if not google_configured():
        raise HTTPException(status_code=503, detail="Google OAuth is not configured")
    import jwt as pyjwt
    from pkg.auth.jwt_auth import JWT_ALGORITHM, JWT_SECRET

    now = datetime.now(timezone.utc)
    state_jwt = pyjwt.encode(
        {
            "type": "oauth_state",
            "nonce": new_oauth_state(),
            "exp": now + timedelta(minutes=10),
            "iat": now,
        },
        JWT_SECRET,
        algorithm=JWT_ALGORITHM,
    )
    return RedirectResponse(build_google_auth_url(state=state_jwt), status_code=302)


@router.get("/google/callback")
async def google_callback(
    code: str | None = None,
    state: str | None = None,
    error: str | None = None,
):
    login_url = f"{APP_BASE_URL}/auth/login.html"
    if error:
        return RedirectResponse(f"{login_url}?error=google_denied", status_code=302)
    if not code or not state:
        return RedirectResponse(f"{login_url}?error=google_missing", status_code=302)
    if not google_configured():
        return RedirectResponse(f"{login_url}?error=google_unconfigured", status_code=302)

    import jwt as pyjwt
    from pkg.auth.jwt_auth import JWT_ALGORITHM, JWT_SECRET

    try:
        payload = pyjwt.decode(state, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        if payload.get("type") != "oauth_state":
            raise ValueError("bad state")
    except Exception:
        return RedirectResponse(f"{login_url}?error=google_state", status_code=302)

    try:
        tokens = exchange_code_for_tokens(code)
        info = fetch_google_userinfo(tokens["access_token"])
    except Exception:
        logger.exception("google token exchange failed")
        return RedirectResponse(f"{login_url}?error=google_token", status_code=302)

    google_id = info.get("sub")
    email = (info.get("email") or "").strip().lower()
    email_verified = bool(info.get("email_verified"))
    if not google_id or not email:
        return RedirectResponse(f"{login_url}?error=google_profile", status_code=302)

    given = (info.get("given_name") or "").strip() or None
    family = (info.get("family_name") or "").strip() or None
    user, _created = upsert_google_user(
        google_id=google_id,
        email=email,
        email_verified=email_verified or True,
        first_name=given,
        last_name=family,
    )
    if not user.get("email_verified"):
        mark_email_verified(user["id"])
        user = get_user_by_id(user["id"]) or user
    app_code = secrets.token_urlsafe(32)
    store_oauth_code(user["id"], app_code)
    return RedirectResponse(
        f"{APP_BASE_URL}/auth/oauth.html?code={app_code}",
        status_code=302,
    )


@router.post("/google/exchange")
async def google_exchange(body: OAuthExchangeBody):
    user = consume_oauth_code(body.code)
    if user is None:
        raise HTTPException(status_code=400, detail="Google sign-in expired. Try again.")
    token = issue_token(user)
    return {"access_token": token, "token_type": "bearer", "user": user}


@router.get("/me")
async def me(credentials: HTTPAuthorizationCredentials = Depends(_bearer)):
    if credentials is None:
        raise HTTPException(status_code=401, detail="missing token")
    ident = verify_token(credentials.credentials)
    if ident is None:
        raise HTTPException(status_code=401, detail="invalid or expired token")
    user = get_user_by_id(ident["id"])
    return user or ident


@router.get("/me/export")
async def export_me(user: dict = Depends(require_dashboard_user)):
    data = export_user_account(user["id"])
    if data is None:
        raise HTTPException(status_code=404, detail="account not found")
    return data


@router.delete("/me")
async def delete_me(user: dict = Depends(require_dashboard_user)):
    if not delete_user_account(user["id"]):
        raise HTTPException(status_code=404, detail="account not found")
    return {"status": "deleted", "detail": "Account credentials removed. Re-signup creates a new tenant."}


@router.post("/logout")
async def logout():
    return {"status": "logged out"}
