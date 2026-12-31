"""Local dashboard auth — email/password on your control plane (§20 auth).

Self-hosted: users sign up on your instance; JWTs are signed with your KORISEC_JWT_SECRET.
Cloud uses the same routes against the managed control plane.
"""
from __future__ import annotations

from typing import Any

from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from pydantic import BaseModel

from deps import get_auth
from pkg.auth.jwt_auth import (
    authenticate,
    create_user,
    issue_token,
    verify_token,
)

router = APIRouter()
_bearer = HTTPBearer(auto_error=False)


class SignupBody(BaseModel):
    email: str
    password: str


class LoginBody(BaseModel):
    email: str
    password: str


@router.post("/signup", status_code=status.HTTP_201_CREATED)
async def signup(body: SignupBody):
    if not body.email or not body.password:
        raise HTTPException(status_code=400, detail="email and password required")
    if len(body.password) < 6:
        raise HTTPException(status_code=400, detail="password must be at least 6 characters")
    try:
        user = create_user(body.email, body.password)
    except ValueError:
        raise HTTPException(status_code=409, detail="user already exists")
    token = issue_token(user)
    return {"access_token": token, "token_type": "bearer", "user": user}


@router.post("/login")
async def login(body: LoginBody):
    user = authenticate(body.email, body.password)
    if user is None:
        raise HTTPException(status_code=401, detail="invalid email or password")
    token = issue_token(user)
    return {"access_token": token, "token_type": "bearer", "user": user}


@router.get("/me")
async def me(credentials: HTTPAuthorizationCredentials = Depends(_bearer)):
    if credentials is None:
        raise HTTPException(status_code=401, detail="missing token")
    user = verify_token(credentials.credentials)
    if user is None:
        raise HTTPException(status_code=401, detail="invalid or expired token")
    return user


@router.post("/logout")
async def logout():
    # Stateless JWT — client discards the token.
    return {"status": "logged out"}
