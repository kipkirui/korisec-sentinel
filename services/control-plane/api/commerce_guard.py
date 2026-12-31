"""Guard rails for KoriSec Cloud–only HTTP routes."""

from __future__ import annotations

from fastapi import HTTPException, status

from pkg.core.commerce import cloud_commerce_enabled


def require_cloud_commerce() -> None:
    if not cloud_commerce_enabled():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Cloud commerce is not enabled on this control plane",
        )