"""KoriSec LLM router (§12): multi-provider routing with failover and capability tags."""

from .router import (
    ALL_TAGS,
    DEFAULT_FAILOVER,
    DEFAULT_PROVIDERS,
    LLMProvider,
    LLMRouter,
    ProviderCategory,
    ProviderStatus,
    RoutingDecision,
    RoutingError,
    TAG_CHEAP,
    TAG_CODE,
    TAG_SECURITY_ANALYSIS,
    TAG_TOOL_USE,
    TAG_UNCONSTRAINED,
    TAG_FAST,
)

__all__ = [
    "ALL_TAGS",
    "DEFAULT_FAILOVER",
    "DEFAULT_PROVIDERS",
    "LLMProvider",
    "LLMRouter",
    "ProviderCategory",
    "ProviderStatus",
    "RoutingDecision",
    "RoutingError",
    "TAG_CHEAP",
    "TAG_CODE",
    "TAG_SECURITY_ANALYSIS",
    "TAG_TOOL_USE",
    "TAG_UNCONSTRAINED",
    "TAG_FAST",
]
