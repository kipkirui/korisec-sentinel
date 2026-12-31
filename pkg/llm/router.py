"""KoriSec LLM router v1 (§12).

Multi-provider routing with failover and capability tags. The router itself
makes no provider API calls -- it decides *which* provider/category to use and
returns a routing decision the caller can act on. Concrete provider clients
(OpenAI, Qwen, Ollama, …) are injected per deployment.

Routing policy (§12.1):
  1. Preferred Western models (analysis, safe coding)
  2. Failover to Chinese providers when rate-limited, refused, or over cost/latency
  3. Local models for air-gapped / privacy-critical paths

Capability tags (§12.2): code, security_analysis, unconstrained, tool_use, fast, cheap.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Any, Optional


class ProviderCategory(str, Enum):
    GATEWAY = "gateway"
    WESTERN = "western"
    CHINESE = "chinese"
    LOCAL = "local"


class ProviderStatus(str, Enum):
    HEALTHY = "healthy"
    RATE_LIMITED = "rate_limited"
    UNAVAILABLE = "unavailable"
    REFUSING = "refusing"


# Capability tags (§12.2)
TAG_CODE = "code"
TAG_SECURITY_ANALYSIS = "security_analysis"
TAG_UNCONSTRAINED = "unconstrained"
TAG_TOOL_USE = "tool_use"
TAG_FAST = "fast"
TAG_CHEAP = "cheap"

ALL_TAGS = {
    TAG_CODE,
    TAG_SECURITY_ANALYSIS,
    TAG_UNCONSTRAINED,
    TAG_TOOL_USE,
    TAG_FAST,
    TAG_CHEAP,
}

# §12.1 example provider map (user-configurable in korisec.yaml)
DEFAULT_PROVIDERS: dict[ProviderCategory, list[str]] = {
    ProviderCategory.GATEWAY: ["openrouter"],
    ProviderCategory.WESTERN: ["openai", "anthropic", "gemini"],
    ProviderCategory.CHINESE: ["qwen", "deepseek", "glm", "yi"],
    ProviderCategory.LOCAL: ["ollama", "vllm", "llama.cpp"],
}

# Default failover chain (§12.1) — gateway first when configured (OpenRouter).
DEFAULT_FAILOVER: list[ProviderCategory] = [
    ProviderCategory.GATEWAY,
    ProviderCategory.WESTERN,
    ProviderCategory.CHINESE,
    ProviderCategory.LOCAL,
]


def _default_tags(category: ProviderCategory) -> set[str]:
    """Sensible default capability tags per provider category (§12.2).

    Operators override these in ``korisec.yaml`` per deployed model.
    """
    return {
        ProviderCategory.GATEWAY: {TAG_CODE, TAG_SECURITY_ANALYSIS, TAG_TOOL_USE, TAG_FAST, TAG_CHEAP},
        ProviderCategory.WESTERN: {TAG_CODE, TAG_SECURITY_ANALYSIS, TAG_TOOL_USE, TAG_FAST, TAG_CHEAP},
        ProviderCategory.CHINESE: {TAG_CODE, TAG_SECURITY_ANALYSIS, TAG_UNCONSTRAINED, TAG_TOOL_USE},
        ProviderCategory.LOCAL: {TAG_CODE, TAG_FAST, TAG_CHEAP},
    }[category]


@dataclass
class LLMProvider:
    name: str
    category: ProviderCategory
    models: list[str] = field(default_factory=list)
    capability_tags: set[str] = field(default_factory=set)
    status: ProviderStatus = ProviderStatus.HEALTHY
    last_error: Optional[str] = None

    def supports(self, *tags: str) -> bool:
        return all(t in self.capability_tags for t in tags)

    def is_usable(self) -> bool:
        return self.status in (ProviderStatus.HEALTHY,)


@dataclass
class RoutingDecision:
    """Audit record for a routing decision (§20.7 GET /llm/routes)."""

    provider: str
    category: ProviderCategory
    model: Optional[str]
    capability_tags: list[str]
    reason: str
    attempt: int
    failover_chain: list[str]
    timestamp: str = field(
        default_factory=lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    )


class LLMRouter:
    """Selects an LLM provider/model for a task, with failover.

    Parameters:
        providers: configured providers (defaults to §12.1 map).
        failover: category failover order (defaults to western -> chinese -> local).
    """

    def __init__(
        self,
        providers: Optional[dict[ProviderCategory, list[LLMProvider]]] = None,
        failover: Optional[list[ProviderCategory]] = None,
    ) -> None:
        if providers is None:
            providers = {}
            for category, names in DEFAULT_PROVIDERS.items():
                providers[category] = [
                    LLMProvider(
                        name=n,
                        category=category,
                        capability_tags=_default_tags(category),
                    )
                    for n in names
                ]
        self._providers: dict[ProviderCategory, list[LLMProvider]] = providers
        self._failover = failover or list(DEFAULT_FAILOVER)
        self._decisions: list[RoutingDecision] = []

    # ------------------------------------------------------------------ #
    # Configuration / health
    # ------------------------------------------------------------------ #
    def set_provider_status(self, name: str, status: ProviderStatus, error: Optional[str] = None) -> None:
        for cat_providers in self._providers.values():
            for p in cat_providers:
                if p.name == name:
                    p.status = status
                    p.last_error = error
                    return
        raise KeyError(f"unknown provider: {name}")

    def healthy_providers(self) -> list[LLMProvider]:
        return [p for cats in self._providers.values() for p in cats if p.is_usable()]

    # ------------------------------------------------------------------ #
    # Routing
    # ------------------------------------------------------------------ #
    def route(
        self,
        *tags: str,
        preferred: Optional[ProviderCategory] = None,
        require_unconstrained_consent: bool = False,
    ) -> RoutingDecision:
        """Pick the best provider for a task requiring ``tags``.

        Walks the failover chain starting at ``preferred`` (or GATEWAY),
        returning the first healthy provider that supports all tags.
        Raises ``RoutingError`` if no usable provider matches.

        ``require_unconstrained_consent`` enforces §12.2: tasks tagged
        ``security_analysis`` + ``unconstrained`` (red-team / deep hypothesis)
        proceed only with explicit policy consent.
        """
        tags = tuple(tags)
        unknown = set(tags) - ALL_TAGS
        if unknown:
            raise RoutingError(f"unknown capability tags: {sorted(unknown)}")

        if TAG_UNCONSTRAINED in tags and TAG_SECURITY_ANALYSIS in tags:
            if not require_unconstrained_consent:
                raise RoutingError(
                    "security_analysis + unconstrained routing requires explicit policy consent"
                )

        order = self._failover_order(preferred)
        last_error: Optional[str] = None

        for attempt, category in enumerate(order, start=1):
            provider = self._pick_provider(category, tags)
            if provider is not None:
                reason = self._reason(category, attempt, tags)
                decision = RoutingDecision(
                    provider=provider.name,
                    category=category,
                    model=(provider.models[0] if provider.models else None),
                    capability_tags=list(tags),
                    reason=reason,
                    attempt=attempt,
                    failover_chain=[c.value for c in order],
                )
                self._decisions.append(decision)
                return decision
            last_error = f"{category.value}: no healthy provider supports {list(tags)}"

        raise RoutingError(f"no usable provider for tags {list(tags)}: {last_error}")

    def _failover_order(self, preferred: Optional[ProviderCategory]) -> list[ProviderCategory]:
        if preferred is None:
            preferred = ProviderCategory.GATEWAY
        if preferred not in self._failover:
            return [preferred, *self._failover]
        idx = self._failover.index(preferred)
        return self._failover[idx:] + self._failover[:idx]

    def _pick_provider(
        self, category: ProviderCategory, tags: tuple[str, ...]
    ) -> Optional[LLMProvider]:
        best: Optional[LLMProvider] = None
        for p in self._providers.get(category, []):
            if not p.is_usable():
                continue
            if not p.supports(*tags):
                continue
            if best is None or len(p.capability_tags) > len(best.capability_tags):
                best = p
        return best

    @staticmethod
    def _reason(category: ProviderCategory, attempt: int, tags: tuple[str, ...]) -> str:
        base = f"{category.value} provider selected for tags {list(tags)}"
        if attempt > 1:
            base = f"failover attempt {attempt}: {base}"
        return base

    # ------------------------------------------------------------------ #
    # Audit
    # ------------------------------------------------------------------ #
    def last_decisions(self, n: int = 10) -> list[RoutingDecision]:
        return list(self._decisions[-n:])

    def clear_decisions(self) -> None:
        self._decisions.clear()


class RoutingError(Exception):
    """Raised when no provider can serve a routing request."""
