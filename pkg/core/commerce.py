"""Cloud commerce feature flags (billing, hosted models metering)."""

from __future__ import annotations

import os


def cloud_commerce_enabled() -> bool:
    """True when this control plane build runs KoriSec Cloud commercial features."""
    val = os.getenv("KORISEC_CLOUD_COMMERCE", "").strip().lower()
    if val in ("1", "true", "yes", "on"):
        return True
    if val in ("0", "false", "no", "off"):
        return False
    # Cloud mode implies hosted multi-tenant product (private deploy overlay).
    cloud = os.getenv("KORISEC_CLOUD_MODE", "").strip().lower()
    return cloud in ("1", "true", "yes", "on")