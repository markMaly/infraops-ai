"""AI provider interfaces for hybrid local/cloud inference (XXXVI.7 / Hybrid AI).

Recommendations never bypass deterministic safety validation.
Synthetic evidence must not be classified as production evidence.

Transport note: OpenAI cloud and OpenAI-compatible local HTTP remain owned by
`resolver.runtime.resolver_ai`. This module names provider profiles (openai,
openai_compat, ollama, vllm, null/deterministic) and builds thin adapters so
operators can configure hybrid routing without a parallel recommendation engine.
"""
from __future__ import annotations

import os
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable


# Local GPU idle / WoL lifecycle default (ai_power). Not the mutation deadline.
WOL_IDLE_SLA_SECONDS = 1800
# Advisory assist soft deadline (escalate / fail-closed assist only).
DEFAULT_AI_ADVISORY_DEADLINE_SECONDS = 1800

LOCAL_PROVIDER_KINDS = frozenset({"openai_compat", "ollama", "vllm", "null", "deterministic"})
CLOUD_PROVIDER_KINDS = frozenset({"openai", "anthropic", "gemini", "null", "deterministic"})
ALL_PROVIDER_KINDS = frozenset(LOCAL_PROVIDER_KINDS | CLOUD_PROVIDER_KINDS)


@dataclass(frozen=True)
class ProviderResponse:
    """Normalized provider result; transport code supplies the raw response."""

    text: str
    input_tokens: int | None = None
    output_tokens: int | None = None
    model: str = ""
    request_id: str = ""


def normalize_provider_usage(usage: Any, input_key: str, output_key: str) -> tuple[int | None, int | None]:
    if usage is None:
        return None, None
    if not isinstance(usage, dict):
        raise ValueError("provider_usage_invalid")
    input_tokens, output_tokens = usage.get(input_key), usage.get(output_key)
    if (type(input_tokens) is not int or input_tokens < 0
            or type(output_tokens) is not int or output_tokens < 0):
        raise ValueError("provider_usage_invalid")
    return input_tokens, output_tokens


def normalize_provider_response(payload: dict[str, Any], *, provider: str) -> ProviderResponse:
    """Normalize documented response usage fields without inventing missing data."""
    if not isinstance(payload, dict):
        raise ValueError("provider_response_must_be_object")
    usage = payload.get("usage")
    if "usage" in payload and usage is None:
        raise ValueError("provider_usage_invalid")
    if isinstance(usage, dict) and ("prompt_tokens" in usage or "completion_tokens" in usage):
        input_tokens, output_tokens = normalize_provider_usage(usage, "prompt_tokens", "completion_tokens")
    else:
        input_tokens, output_tokens = normalize_provider_usage(usage, "input_tokens", "output_tokens")
    text = payload.get("output_text") or payload.get("text")
    if not text and isinstance(payload.get("content"), list):
        text = "".join(str(item.get("text", "")) for item in payload["content"] if isinstance(item, dict))
    if not isinstance(text, str):
        raise ValueError(f"{provider}_response_text_unavailable")
    return ProviderResponse(
        text=text,
        input_tokens=input_tokens,
        output_tokens=output_tokens,
        model=str(payload.get("model") or ""),
        request_id=str(payload.get("id") or payload.get("request_id") or ""),
    )


def classify_provider_error(status: int | None, *, retry_after: str | None = None) -> dict[str, Any]:
    """Classify transport failures for bounded retry/fallback decisions."""
    if status == 429:
        return {"kind": "rate_limited", "retryable": True, "retry_after": retry_after}
    if status is not None and status >= 500:
        return {"kind": "provider_unavailable", "retryable": True, "retry_after": retry_after}
    if status in (401, 403):
        return {"kind": "provider_not_authorized", "retryable": False, "retry_after": None}
    if status is not None and 400 <= status < 500:
        return {"kind": "provider_request_rejected", "retryable": False, "retry_after": None}
    return {"kind": "provider_transport_error", "retryable": True, "retry_after": retry_after}


@dataclass(frozen=True)
class RemediationRecommendation:
    summary: str
    actions: tuple[str, ...]
    confidence: float
    evidence_class: str  # "production" | "hermetic" | "synthetic" | "unknown"
    provider: str
    requires_safety_validation: bool = True
    metadata: dict[str, Any] = field(default_factory=dict)


def assert_not_synthetic_production_evidence(recommendation: RemediationRecommendation) -> None:
    if recommendation.evidence_class == "synthetic" and recommendation.metadata.get("treat_as_production") is True:
        raise ValueError("synthetic_evidence_cannot_be_production")
    if recommendation.evidence_class == "synthetic" and recommendation.requires_safety_validation is False:
        raise ValueError("synthetic_recommendation_must_require_safety_validation")


class AiInferenceProvider(ABC):
    @abstractmethod
    def recommend(self, incident: dict, *, knowledge: dict | None = None) -> RemediationRecommendation:
        raise NotImplementedError

    @property
    def kind(self) -> str:
        return getattr(self, "provider_kind", "unknown")

    @property
    def transport(self) -> str:
        """Concrete HTTP/transport profile used by resolver_ai."""
        return getattr(self, "transport_kind", "none")


class LocalInferenceProvider(AiInferenceProvider):
    """Local inference stub — returns hermetic recommendations only."""

    provider_kind = "openai_compat"
    transport_kind = "openai_compat_chat_completions"

    def recommend(self, incident: dict, *, knowledge: dict | None = None) -> RemediationRecommendation:
        return RemediationRecommendation(
            summary="local_inference_unavailable",
            actions=(),
            confidence=0.0,
            evidence_class="hermetic",
            provider="local",
            requires_safety_validation=True,
            metadata={
                "available": False,
                "stub": True,
                "incident_id": incident.get("id"),
                "knowledge_keys": sorted((knowledge or {}).keys()),
            },
        )


class CloudInferenceProvider(AiInferenceProvider):
    """Cloud inference stub — never auto-authorizes mutations."""

    provider_kind = "openai"
    transport_kind = "openai_responses"

    def recommend(self, incident: dict, *, knowledge: dict | None = None) -> RemediationRecommendation:
        return RemediationRecommendation(
            summary="cloud_inference_deferred",
            actions=(),
            confidence=0.0,
            evidence_class="hermetic",
            provider="cloud",
            requires_safety_validation=True,
            metadata={"available": False, "stub": True, "incident_id": incident.get("id")},
        )


class NullAiProvider(AiInferenceProvider):
    """Explicit no-AI path for deterministic Mode 1 recovery."""

    provider_kind = "null"
    transport_kind = "none"

    def recommend(self, incident: dict, *, knowledge: dict | None = None) -> RemediationRecommendation:
        return RemediationRecommendation(
            summary="ai_disabled",
            actions=(),
            confidence=0.0,
            evidence_class="hermetic",
            provider="null",
            requires_safety_validation=True,
            metadata={"available": False, "stub": True, "incident_id": incident.get("id")},
        )


class DeterministicAiProvider(NullAiProvider):
    """Alias of null — Mode 1 deterministic recovery without LLM assist."""

    provider_kind = "deterministic"


class OllamaLocalProvider(LocalInferenceProvider):
    """Ollama via OpenAI-compatible /chat/completions (same local transport)."""

    provider_kind = "ollama"
    transport_kind = "openai_compat_chat_completions"


class VllmLocalProvider(LocalInferenceProvider):
    """vLLM OpenAI-compatible server (same local transport)."""

    provider_kind = "vllm"
    transport_kind = "openai_compat_chat_completions"


class OpenAICompatLocalProvider(LocalInferenceProvider):
    """Generic OpenAI-compatible local endpoint."""

    provider_kind = "openai_compat"
    transport_kind = "openai_compat_chat_completions"


class OpenAICloudProvider(CloudInferenceProvider):
    """OpenAI Responses API cloud transport."""

    provider_kind = "openai"
    transport_kind = "openai_responses"


class AnthropicCloudProvider(CloudInferenceProvider):
    """Anthropic Messages API profile; disabled until explicitly configured."""

    provider_kind = "anthropic"
    transport_kind = "anthropic_messages"


class GeminiCloudProvider(CloudInferenceProvider):
    """Google Gemini generateContent profile; disabled until explicitly configured."""

    provider_kind = "gemini"
    transport_kind = "gemini_generate_content"


@dataclass(frozen=True)
class TransportCallableProvider:
    """Thin adapter: resolver_ai local()/cloud() must accept the sanitized prompt (BUG-FR-021)."""

    name: str
    provider_kind: str
    transport_kind: str
    call: Callable[[str], str]

    def invoke(self, prompt: str) -> str:
        if not isinstance(prompt, str):
            raise TypeError("provider_requires_sanitized_prompt_str")
        return self.call(prompt)


class ProviderDiscoveryPort(ABC):
    """Read-only inventory; each returned provider's models are a complete snapshot."""

    @abstractmethod
    def discover(self) -> list[dict[str, Any]]:
        raise NotImplementedError


@dataclass(frozen=True)
class CallableProviderDiscoveryAdapter(ProviderDiscoveryPort):
    """Explicit adapter; discovery cannot download models or authorize changes."""

    reader: Callable[[], list[dict[str, Any]]]

    def discover(self) -> list[dict[str, Any]]:
        rows = self.reader()
        if not isinstance(rows, list):
            raise ValueError("provider_discovery_must_return_list")
        return rows


def normalize_local_provider(kind: str | None) -> str:
    value = (kind or os.environ.get("INFRAOPS_AI_LOCAL_PROVIDER") or "openai_compat").strip().lower()
    if value not in LOCAL_PROVIDER_KINDS:
        raise ValueError(f"unsupported_local_ai_provider:{value}")
    return value


def normalize_cloud_provider(kind: str | None) -> str:
    value = (kind or os.environ.get("INFRAOPS_AI_CLOUD_PROVIDER") or "openai").strip().lower()
    if value not in CLOUD_PROVIDER_KINDS:
        raise ValueError(f"unsupported_cloud_ai_provider:{value}")
    return value


@dataclass(frozen=True)
class ResolvedProviderConfig:
    backend: str
    provider: str
    endpoint: str
    model: str
    credential: str = field(default="", repr=False)

    @property
    def transport_enabled(self) -> bool:
        return self.provider not in ("null", "deterministic")


def resolve_provider_config(backend: str, *, kind: str | None = None, model: str = "", endpoint: str | None = None) -> ResolvedProviderConfig:
    if backend not in ("local", "cloud"):
        raise ValueError(f"unsupported_ai_backend:{backend}")
    provider = normalize_local_provider(kind) if backend == "local" else normalize_cloud_provider(kind)
    env_prefix = "INFRAOPS_AI_LOCAL" if backend == "local" else "INFRAOPS_AI_CLOUD"
    resolved_endpoint = endpoint if endpoint is not None else os.environ.get(f"{env_prefix}_URL", "")
    credential = ""
    if backend == "cloud" and provider not in ("null", "deterministic"):
        if os.environ.get("INFRAOPS_AI_CLOUD_SECRET_FILE", "").strip():
            raise ValueError("ambiguous_cloud_secret_file_configuration")
        env_name = {"openai": "OPENAI_API_KEY", "anthropic": "ANTHROPIC_API_KEY", "gemini": "GEMINI_API_KEY"}[provider]
        credential = os.environ.get(env_name, "").strip()
        secret_path = os.environ.get(f"{env_prefix}_{provider.upper()}_SECRET_FILE", f"/run/secrets/{provider}").strip()
        if not credential and secret_path:
            try:
                credential = Path(secret_path).read_text(encoding="utf-8").strip()
            except (OSError, UnicodeError):
                credential = ""
    if backend == "cloud" and provider == "openai" and not resolved_endpoint:
        resolved_endpoint = "https://api.openai.com/v1/responses"
    if backend == "cloud" and provider == "anthropic" and not resolved_endpoint:
        resolved_endpoint = "https://api.anthropic.com/v1/messages"
    if backend == "cloud" and provider == "gemini" and not resolved_endpoint:
        resolved_endpoint = "https://generativelanguage.googleapis.com/v1beta/models/{model}:generateContent".format(model=model)
    if backend == "local" and not resolved_endpoint:
        resolved_endpoint = "http://127.0.0.1:11434" if provider == "ollama" else ""
    return ResolvedProviderConfig(backend, provider, resolved_endpoint, model, credential)


def build_local_provider(kind: str | None = None) -> AiInferenceProvider:
    normalized = normalize_local_provider(kind)
    mapping = {
        "openai_compat": OpenAICompatLocalProvider,
        "ollama": OllamaLocalProvider,
        "vllm": VllmLocalProvider,
        "null": NullAiProvider,
        "deterministic": DeterministicAiProvider,
    }
    return mapping[normalized]()


def build_cloud_provider(kind: str | None = None) -> AiInferenceProvider:
    normalized = normalize_cloud_provider(kind)
    mapping = {
        "openai": OpenAICloudProvider,
        "anthropic": AnthropicCloudProvider,
        "gemini": GeminiCloudProvider,
        "null": NullAiProvider,
        "deterministic": DeterministicAiProvider,
    }
    return mapping[normalized]()


def provider_allows_transport(kind: str) -> bool:
    return kind not in ("null", "deterministic")


def wrap_transport(name: str, provider_kind: str, call: Callable[[str], str]) -> TransportCallableProvider:
    if name == "local":
        transport = "openai_compat_chat_completions"
    elif name == "cloud":
        transport = "openai_responses"
    else:
        raise ValueError(f"unsupported_backend_name:{name}")
    if not provider_allows_transport(provider_kind):
        raise ValueError(f"provider_has_no_transport:{provider_kind}")
    if not callable(call):
        raise TypeError("provider_call_not_callable")
    return TransportCallableProvider(
        name=name,
        provider_kind=provider_kind,
        transport_kind=transport,
        call=call,
    )


def provider_matrix() -> dict[str, Any]:
    """Operator-facing matrix of supported providers × transports × modes."""
    return {
        "schema": 1,
        "local_providers": sorted(LOCAL_PROVIDER_KINDS),
        "cloud_providers": sorted(CLOUD_PROVIDER_KINDS),
        "modes": ["local_first", "local_only", "cloud_first", "cloud_only", "hybrid", "offline"],
        "transports": {
            "openai_compat": "INFRAOPS_LOCAL_AI_URL + /chat/completions (ollama/vllm/compat)",
            "openai": "https://api.openai.com/v1/responses",
            "anthropic": "https://api.anthropic.com/v1/messages",
            "gemini": "generativelanguage.googleapis.com/v1beta/models/*:generateContent",
            "null": "deterministic Mode 1 — no LLM transport",
            "deterministic": "alias of null",
        },
        "wol_idle_sla_seconds": WOL_IDLE_SLA_SECONDS,
        "ai_advisory_deadline_seconds_default": DEFAULT_AI_ADVISORY_DEADLINE_SECONDS,
        "incident_memory_rag": "concept_vocabulary_sqlite",
        "safety": "requires_safety_validation=True; recommendations never authorize mutation",
        "cost": "reserve_cost/settle_cost cloud ledger",
    }


def ai_advisory_deadline_seconds(config: dict | None = None) -> int:
    """Soft advisory assist deadline (default 30m). Does not change mutation deadline_seconds."""
    if isinstance(config, dict):
        ai = config.get("ai") if isinstance(config.get("ai"), dict) else {}
        raw = ai.get("advisory_deadline_seconds")
        if type(raw) is int and 60 <= raw <= 86400:
            return raw
    env = os.environ.get("INFRAOPS_AI_ADVISORY_DEADLINE_SECONDS", "").strip()
    if env.isdigit():
        value = int(env)
        if 60 <= value <= 86400:
            return value
    return DEFAULT_AI_ADVISORY_DEADLINE_SECONDS


def validate_ai_config_block(ai: dict | None) -> list[str]:
    """Validate optional production.config `ai` section. Empty/missing is OK under freeze."""
    if ai is None:
        return []
    if not isinstance(ai, dict):
        return ["ai_block_not_object"]
    errors: list[str] = []
    mode = ai.get("mode")
    if mode is not None and mode not in (
        "local_first",
        "local_only",
        "cloud_first",
        "cloud_only",
        "hybrid",
        "offline",
    ):
        errors.append(f"ai_mode_invalid:{mode}")
    local = ai.get("local_provider")
    if local is not None:
        try:
            normalize_local_provider(str(local))
        except ValueError as exc:
            errors.append(str(exc))
    cloud = ai.get("cloud_provider")
    if cloud is not None:
        try:
            normalize_cloud_provider(str(cloud))
        except ValueError as exc:
            errors.append(str(exc))
    # Cloud-only / offline installs must not require a local endpoint.
    if mode == "cloud_only" and local not in (None, "null", "deterministic"):
        # Allowed, but local is unused; null is the recommended profile.
        pass
    if mode == "offline" and (
        (local is not None and local not in ("null", "deterministic"))
        or (cloud is not None and cloud not in ("null", "deterministic"))
    ):
        errors.append("offline_mode_requires_null_providers")
    deadline = ai.get("advisory_deadline_seconds")
    if deadline is not None and (type(deadline) is not int or not 60 <= deadline <= 86400):
        errors.append("ai_advisory_deadline_invalid")
    wol_idle = ai.get("wol_idle_seconds")
    if wol_idle is not None and (type(wol_idle) is not int or not 60 <= wol_idle <= 86400):
        errors.append("ai_wol_idle_invalid")
    if ai.get("recommendations_authorize_mutation") is True:
        errors.append("ai_must_not_authorize_mutation")
    return errors
