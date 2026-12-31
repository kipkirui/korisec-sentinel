"""Configured LLM providers (direct vendors + OpenRouter gateway)."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from pkg.auth.env_secrets import read_secret
from pkg.llm.key_security import require_encrypted_provider_keys
from pkg.llm.secrets import decrypt_api_key, encrypt_api_key


OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"
OPENROUTER_DEFAULT_MODEL = os.getenv(
    "OPENROUTER_DEFAULT_MODEL", "anthropic/claude-3.5-sonnet"
)

# Provider metadata for UI and routing defaults.
PROVIDER_CATALOG: dict[str, dict[str, Any]] = {
    "openrouter": {
        "label": "OpenRouter (one key, many models)",
        "category": "gateway",
        "default_tags": ["code", "security_analysis", "tool_use", "fast"],
        "default_model": OPENROUTER_DEFAULT_MODEL,
        "env_api_key": "OPENROUTER_API_KEY",
        "description": "Single API key; switch models without separate vendor accounts.",
    },
    "openai": {
        "label": "OpenAI",
        "category": "western",
        "default_tags": ["code", "tool_use", "fast"],
        "default_model": "gpt-4o",
        "env_api_key": "OPENAI_API_KEY",
    },
    "anthropic": {
        "label": "Anthropic",
        "category": "western",
        "default_tags": ["code", "security_analysis", "tool_use"],
        "default_model": "claude-3-5-sonnet-20241022",
        "env_api_key": "ANTHROPIC_API_KEY",
    },
    "gemini": {
        "label": "Google Gemini",
        "category": "western",
        "default_tags": ["code", "fast"],
        "default_model": "gemini-2.0-flash",
        "env_api_key": "GEMINI_API_KEY",
    },
    "qwen": {
        "label": "Qwen",
        "category": "chinese",
        "default_tags": ["security_analysis", "unconstrained"],
        "default_model": "qwen2.5-coder-32b-instruct",
        "env_api_key": "QWEN_API_KEY",
    },
    "deepseek": {
        "label": "DeepSeek",
        "category": "chinese",
        "default_tags": ["security_analysis", "unconstrained", "code"],
        "default_model": "deepseek-chat",
        "env_api_key": "DEEPSEEK_API_KEY",
    },
    "ollama": {
        "label": "Ollama (local)",
        "category": "local",
        "default_tags": ["code", "fast", "cheap"],
        "default_model": "llama3.2",
        "env_api_key": None,
        "env_base_url": "OLLAMA_BASE_URL",
    },
}


@dataclass
class ProviderConnection:
    provider_id: str
    category: str
    models: list[str] = field(default_factory=list)
    capability_tags: list[str] = field(default_factory=list)
    api_key_enc: Optional[str] = None
    base_url: Optional[str] = None
    fallbacks: list[str] = field(default_factory=list)
    source: str = "api"  # api | env

    def has_credentials(self) -> bool:
        if self.provider_id == "ollama":
            return bool(self.base_url)
        return bool(self.api_key_enc)

    def to_public(self) -> dict[str, Any]:
        meta = PROVIDER_CATALOG.get(self.provider_id, {})
        return {
            "id": self.provider_id,
            "label": meta.get("label", self.provider_id),
            "category": self.category,
            "models": self.models,
            "capability_tags": self.capability_tags,
            "fallbacks": self.fallbacks,
            "status": "connected" if self.has_credentials() else "disconnected",
            "source": self.source,
            "key_visible": self.source == "api",
        }


class LLMProviderStore:
    def __init__(self, path: Optional[Path] = None) -> None:
        if path is not None:
            self._path = path
        else:
            configured = os.getenv("KORISEC_LLM_PROVIDERS_FILE")
            if configured:
                self._path = Path(configured)
            else:
                data_dir = Path(os.getenv("KORISEC_DATA_DIR", "."))
                self._path = data_dir / "llm_providers.json"
        self._by_id: dict[str, ProviderConnection] = {}
        self._load()
        self._sync_env_providers()

    def _load(self) -> None:
        if not self._path.exists():
            return
        try:
            raw = json.loads(self._path.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            return
        for item in raw.get("providers", []):
            conn = ProviderConnection(**item)
            self._by_id[conn.provider_id] = conn

    def _persist(self) -> None:
        self._path.parent.mkdir(parents=True, exist_ok=True)
        payload = {
            "providers": [
                {
                    "provider_id": p.provider_id,
                    "category": p.category,
                    "models": p.models,
                    "capability_tags": p.capability_tags,
                    "api_key_enc": p.api_key_enc,
                    "base_url": p.base_url,
                    "fallbacks": p.fallbacks,
                    "source": p.source,
                }
                for p in self._by_id.values()
                if p.source == "api"
            ]
        }
        self._path.write_text(json.dumps(payload, indent=2), encoding="utf-8")

    def _sync_env_providers(self) -> None:
        from pkg.llm.hosted_gateway import cloud_mode

        for pid, meta in PROVIDER_CATALOG.items():
            # In multi-tenant Cloud, platform OpenRouter key is not a shared store entry.
            if pid == "openrouter" and cloud_mode():
                continue
            env_name = meta.get("env_api_key")
            key = read_secret(env_name) if env_name else None
            base = read_secret(meta["env_base_url"]) if meta.get("env_base_url") else None
            if not key and not base:
                continue
            existing = self._by_id.get(pid)
            if existing and existing.source == "api" and existing.has_credentials():
                continue
            enc = encrypt_api_key(key) if key else None
            if pid == "ollama" and base:
                enc = None
            self._by_id[pid] = ProviderConnection(
                provider_id=pid,
                category=meta["category"],
                models=[meta.get("default_model", "")],
                capability_tags=list(meta.get("default_tags", [])),
                api_key_enc=enc,
                base_url=base if pid == "ollama" else (OPENROUTER_BASE_URL if pid == "openrouter" else None),
                source="env",
            )

    def list_public(self) -> list[dict[str, Any]]:
        out: list[dict[str, Any]] = []
        seen = set(self._by_id.keys())
        for pid in PROVIDER_CATALOG:
            if pid in self._by_id:
                out.append(self._by_id[pid].to_public())
            else:
                meta = PROVIDER_CATALOG[pid]
                out.append(
                    {
                        "id": pid,
                        "label": meta.get("label", pid),
                        "category": meta.get("category"),
                        "models": [meta.get("default_model")] if meta.get("default_model") else [],
                        "capability_tags": meta.get("default_tags", []),
                        "fallbacks": [],
                        "status": "disconnected",
                        "source": None,
                    }
                )
            seen.discard(pid)
        for pid in sorted(seen):
            out.append(self._by_id[pid].to_public())
        return out

    def upsert(
        self,
        provider_id: str,
        *,
        api_key: str,
        model: str,
        capability_tags: list[str],
        fallbacks: Optional[list[str]] = None,
    ) -> dict[str, Any]:
        if api_key:
            require_encrypted_provider_keys()
        meta = PROVIDER_CATALOG.get(provider_id)
        if meta is None:
            raise KeyError(f"unknown provider: {provider_id}")
        base_url: Optional[str] = None
        api_key_enc: Optional[str] = None
        if provider_id == "ollama":
            base_url = (api_key or read_secret("OLLAMA_BASE_URL") or "").strip() or None
        elif provider_id == "openrouter":
            base_url = OPENROUTER_BASE_URL
            api_key_enc = encrypt_api_key(api_key) if api_key else None
        else:
            api_key_enc = encrypt_api_key(api_key) if api_key else None

        conn = ProviderConnection(
            provider_id=provider_id,
            category=meta["category"],
            models=[model] if model else [meta.get("default_model", "")],
            capability_tags=capability_tags or list(meta.get("default_tags", [])),
            api_key_enc=api_key_enc,
            base_url=base_url,
            fallbacks=fallbacks or [],
            source="api",
        )
        self._by_id[provider_id] = conn
        self._persist()
        return conn.to_public()

    def delete(self, provider_id: str) -> bool:
        if provider_id not in self._by_id:
            return False
        if self._by_id[provider_id].source == "env":
            raise ValueError(
                f"{provider_id} is configured via environment; remove the env var instead"
            )
        del self._by_id[provider_id]
        self._persist()
        self._sync_env_providers()
        return True

    def resolved_api_key(self, provider_id: str) -> Optional[str]:
        conn = self._by_id.get(provider_id)
        if conn is None or not conn.api_key_enc:
            return None
        return decrypt_api_key(conn.api_key_enc)

    def build_router_providers(self):
        from pkg.llm.router import LLMProvider, ProviderCategory

        by_category: dict[ProviderCategory, list[LLMProvider]] = {}
        for conn in self._by_id.values():
            if not conn.has_credentials():
                continue
            try:
                cat = ProviderCategory(conn.category)
            except ValueError:
                continue
            by_category.setdefault(cat, []).append(
                LLMProvider(
                    name=conn.provider_id,
                    category=cat,
                    models=conn.models,
                    capability_tags=set(conn.capability_tags),
                )
            )
        return by_category


__all__ = [
    "LLMProviderStore",
    "ProviderConnection",
    "PROVIDER_CATALOG",
    "OPENROUTER_BASE_URL",
    "OPENROUTER_DEFAULT_MODEL",
]