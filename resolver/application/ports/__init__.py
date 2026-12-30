"""Application ports (dependency inversion boundaries).

Integration-candidate additive union (Phases 2/3/4/6/8/9):
- Hard: recovery (P2), security_center (P8), self_healing (P6), incidents+smarthome (P9).
- Soft: memory (P4), twin (P3), twin_predictive_memory (INT-001) via importlib when present.
"""
from __future__ import annotations

import importlib

from .incidents import (
    GrafanaProbePort,
    IncidentEventPublishPort,
    IncidentFeedPort,
    IncidentIntelligencePort,
)
from .recovery import (
    EmergencyStopPort,
    ExecutionPort,
    FencePort,
    ReservationPort,
    VerificationPort,
)
from .security_center import (
    AuthRegressionPort,
    HybridPolicyPort,
    PhaseDependencyPort,
    PrivilegeIsolationPort,
    SecurityAuditPort,
)
from .self_healing import (
    HealDeviceRouterPort,
    HealDisposableRemediatorPort,
    HealIndependentProbePort,
    HealLiveProbeCollectorPort,
    HealSandboxStorePort,
    CascadePrecheckPort,
    HealAdapterRegistryPort,
    HealBudgetPort,
    HealDeviceAdapterPort,
    HealEventOutboxPort,
    HealOutcomeMemoryPort,
    HealVerificationPort,
    TwinScenarioPort,
)
from .smarthome import (
    NetworkObserveStubPort,
    SmartHomeEventPublishPort,
    SmartHomeObservePort,
    SmartHomeObserveServicePort,
)

__all__ = [
    "HealDeviceRouterPort",
    "HealDisposableRemediatorPort",
    "HealIndependentProbePort",
    "HealLiveProbeCollectorPort",
    "HealSandboxStorePort",
    "AuthRegressionPort",
    "CascadePrecheckPort",
    "EmergencyStopPort",
    "ExecutionPort",
    "FencePort",
    "GrafanaProbePort",
    "HealAdapterRegistryPort",
    "HealBudgetPort",
    "HealDeviceAdapterPort",
    "HealEventOutboxPort",
    "HealOutcomeMemoryPort",
    "HealVerificationPort",
    "HybridPolicyPort",
    "IncidentEventPublishPort",
    "IncidentFeedPort",
    "IncidentIntelligencePort",
    "NetworkObserveStubPort",
    "PhaseDependencyPort",
    "PrivilegeIsolationPort",
    "ReservationPort",
    "SecurityAuditPort",
    "SmartHomeEventPublishPort",
    "SmartHomeObservePort",
    "SmartHomeObserveServicePort",
    "TwinScenarioPort",
    "VerificationPort",
]


def _export_optional(module_name: str, names: tuple[str, ...]) -> None:
    global __all__
    try:
        mod = importlib.import_module(f"resolver.application.ports.{module_name}")
    except ImportError:
        return
    g = globals()
    for name in names:
        g[name] = getattr(mod, name)
    __all__ = [*__all__, *names]


_export_optional(
    "memory",
    (
        "BehaviorBaselinePort",
        "CapacityForecastPort",
        "CorrelationMemoryPort",
        "IncidentMemoryPort",
        "LearningFeedbackPort",
        "MemoryEvidencePort",
        "MemoryStorePort",
        "RCAKnowledgePort",
        "RecommendationPort",
        "RemediationMemoryPort",
    ),
)

_export_optional(
    "twin",
    (
        "TwinAdapterProbePort",
        "TwinDiscoveryPort",
        "TwinEventSourcePort",
        "TwinStateStorePort",
        "TwinTopologyPort",
    ),
)

_export_optional(
    "twin_predictive_memory",
    (
        "TwinCapacityMemoryPort",
        "TwinCorrelationMemoryPort",
        "TwinIncidentMemoryPort",
        "TwinPredictiveIntelligencePort",
        "TwinPredictiveMemoryPort",
    ),
)

__all__ = sorted(set(__all__))
