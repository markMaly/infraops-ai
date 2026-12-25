"""Clean architecture façade for InfraOps AI (Phase XXXVI).

Organizes production concerns by responsibility. Existing modules remain the
implementation source of truth; this package provides:
- layer boundaries and import rules
- remediation lifecycle registry (15 steps)
- device capability catalog
- production freeze gates
- AI provider interfaces (no synthetic production evidence)
- startup configuration validation
- canonical module map (phase-named → domain-named)

No new recovery engine. PRODUCTION_* registries stay empty. Physical writes NO-GO.
"""
from __future__ import annotations

from .ai_providers import (
    ALL_PROVIDER_KINDS,
    CLOUD_PROVIDER_KINDS,
    DEFAULT_AI_ADVISORY_DEADLINE_SECONDS,
    LOCAL_PROVIDER_KINDS,
    WOL_IDLE_SLA_SECONDS,
    AiInferenceProvider,
    AnthropicCloudProvider,
    CloudInferenceProvider,
    DeterministicAiProvider,
    GeminiCloudProvider,
    LocalInferenceProvider,
    NullAiProvider,
    OllamaLocalProvider,
    OpenAICloudProvider,
    OpenAICompatLocalProvider,
    ProviderResponse,
    RemediationRecommendation,
    VllmLocalProvider,
    classify_provider_error,
    ai_advisory_deadline_seconds,
    assert_not_synthetic_production_evidence,
    build_cloud_provider,
    build_local_provider,
    normalize_provider_response,
    provider_allows_transport,
    provider_matrix,
    validate_ai_config_block,
    wrap_transport,
)
from .provider_transports import HttpProviderTransport, ProviderTransportConfig, ProviderTransportError
from .config_startup import StartupConfigReport, validate_startup_configuration
from .device_catalog import (
    DEVICE_CATALOG,
    CapabilityStatus,
    DeviceCapability,
    catalog_snapshot,
    classify_capability,
)
from .layers import ARCHITECTURE_LAYERS, FORBIDDEN_DOMAIN_IMPORTS, assert_import_boundaries
from .module_map import CANONICAL_MODULE_MAP, canonical_import_path, legacy_phase_modules
from .production_freeze import (
    ProductionFreezeSnapshot,
    assert_freeze_intact,
    mutations_admitted,
    production_freeze_snapshot,
)
from resolver.domain.policies.freeze import SafetyState
from .remediation_lifecycle import (
    REMEDIATION_LIFECYCLE_STEPS,
    RemediationLifecycleRegistry,
    lifecycle_snapshot,
)

__all__ = [
    "ALL_PROVIDER_KINDS",
    "ARCHITECTURE_LAYERS",
    "AiInferenceProvider",
    "AnthropicCloudProvider",
    "CANONICAL_MODULE_MAP",
    "CLOUD_PROVIDER_KINDS",
    "CapabilityStatus",
    "CloudInferenceProvider",
    "DEFAULT_AI_ADVISORY_DEADLINE_SECONDS",
    "DEVICE_CATALOG",
    "DeterministicAiProvider",
    "DeviceCapability",
    "FORBIDDEN_DOMAIN_IMPORTS",
    "GeminiCloudProvider",
    "LOCAL_PROVIDER_KINDS",
    "LocalInferenceProvider",
    "NullAiProvider",
    "OllamaLocalProvider",
    "OpenAICloudProvider",
    "OpenAICompatLocalProvider",
    "ProviderResponse",
    "ProviderTransportConfig",
    "ProviderTransportError",
    "HttpProviderTransport",
    "ProductionFreezeSnapshot",
    "REMEDIATION_LIFECYCLE_STEPS",
    "RemediationLifecycleRegistry",
    "RemediationRecommendation",
    "SafetyState",
    "StartupConfigReport",
    "VllmLocalProvider",
    "WOL_IDLE_SLA_SECONDS",
    "ai_advisory_deadline_seconds",
    "assert_freeze_intact",
    "assert_import_boundaries",
    "assert_not_synthetic_production_evidence",
    "build_cloud_provider",
    "build_local_provider",
    "canonical_import_path",
    "catalog_snapshot",
    "classify_capability",
    "classify_provider_error",
    "legacy_phase_modules",
    "lifecycle_snapshot",
    "mutations_admitted",
    "normalize_provider_response",
    "production_freeze_snapshot",
    "provider_allows_transport",
    "provider_matrix",
    "validate_ai_config_block",
    "validate_startup_configuration",
    "wrap_transport",
]
