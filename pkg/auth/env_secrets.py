"""Read secrets from environment variables or ``*_FILE`` paths (§13.6, §19.4)."""

from __future__ import annotations

import os
from pathlib import Path
from typing import Optional


def read_secret(name: str, *, default: Optional[str] = None) -> Optional[str]:
    """Return secret from ``NAME`` or trimmed contents of ``NAME_FILE``."""
    direct = os.getenv(name)
    if direct is not None and direct.strip() != "":
        return direct.strip()

    file_var = f"{name}_FILE"
    path = os.getenv(file_var)
    if path:
        text = Path(path).read_text(encoding="utf-8").strip()
        if text:
            return text

    return default


def secret_is_set(name: str) -> bool:
    return read_secret(name) is not None


__all__ = ["read_secret", "secret_is_set"]