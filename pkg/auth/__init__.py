"""KoriSec auth: API key authentication + OIDC helpers (§20 auth, §13.6).

Authentication surface:
  * Bearer API keys for automation (LLM router, sensors, CI)
  * OIDC session cookie for the UI (Phase 1)

Secrets come from environment variables or an external vault — never committed.
"""

from .api_key import APIKey, APIKeyStore, constant_time_compare
from .middleware import require_api_key, require_automation, require_admin, bearer_scheme
from .oidc import OIDCClient, OIDCConfig, OIDCUser

__all__ = [
    "APIKey",
    "APIKeyStore",
    "constant_time_compare",
    "require_api_key",
    "require_automation",
    "require_admin",
    "bearer_scheme",
    "OIDCClient",
    "OIDCConfig",
    "OIDCUser",
]
