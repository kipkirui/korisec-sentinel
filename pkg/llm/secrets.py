"""Encrypt LLM provider API keys at rest."""

from __future__ import annotations

import base64
import hashlib
from typing import Optional

from cryptography.fernet import Fernet, InvalidToken

from pkg.auth.env_secrets import read_secret


def _fernet() -> Optional[Fernet]:
    master = read_secret("LLM_ROUTER_MASTER_KEY")
    if not master:
        return None
    key = base64.urlsafe_b64encode(hashlib.sha256(master.encode()).digest())
    return Fernet(key)


def encryption_available() -> bool:
    return _fernet() is not None


_PLAIN_PREFIX = "plain:"


def encrypt_api_key(plain: str) -> str:
    f = _fernet()
    if f is None:
        return f"{_PLAIN_PREFIX}{plain}"
    return f.encrypt(plain.encode()).decode()


def decrypt_api_key(token: str) -> str:
    if token.startswith(_PLAIN_PREFIX):
        return token[len(_PLAIN_PREFIX) :]
    f = _fernet()
    if f is None:
        raise RuntimeError("LLM_ROUTER_MASTER_KEY is not configured")
    try:
        return f.decrypt(token.encode()).decode()
    except InvalidToken as exc:
        raise RuntimeError("failed to decrypt provider key (wrong LLM_ROUTER_MASTER_KEY?)") from exc


__all__ = ["encrypt_api_key", "decrypt_api_key", "encryption_available"]