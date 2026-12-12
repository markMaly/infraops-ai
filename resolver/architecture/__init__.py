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
    AiInferenceProvider,
    CloudInferenceProvider,
    LocalInferenceProvider,
    NullAiProvider,
    RemediationRecommendation,
    assert_not_synthetic_production_evidence,
)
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
    "ARCHITECTURE_LAYERS",
    "AiInferenceProvider",
    "CANONICAL_MODULE_MAP",
    "CapabilityStatus",
    "CloudInferenceProvider",
    "DEVICE_CATALOG",
    "DeviceCapability",
    "FORBIDDEN_DOMAIN_IMPORTS",
    "LocalInferenceProvider",
    "NullAiProvider",
    "ProductionFreezeSnapshot",
    "REMEDIATION_LIFECYCLE_STEPS",
    "RemediationLifecycleRegistry",
    "RemediationRecommendation",
    "SafetyState",
    "StartupConfigReport",
    "assert_freeze_intact",
    "assert_import_boundaries",
    "assert_not_synthetic_production_evidence",
    "canonical_import_path",
    "catalog_snapshot",
    "classify_capability",
    "legacy_phase_modules",
    "lifecycle_snapshot",
    "mutations_admitted",
    "production_freeze_snapshot",
    "validate_startup_configuration",
]
