"""Application ports (dependency inversion boundaries).

Integration-candidate additive union (Phases 2/3/4/6/8):
- Always export recovery (P2) + security_center (P8) + self_healing (P6).
- Memory (P4) and twin (P3) soft-loaded via importlib when modules exist.
"""
from __future__ import annotations

import importlib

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
    CascadePrecheckPort,
    FakeHealOutcomeMemoryPort,
    FakeTwinScenarioPort,
    HealAdapterRegistryPort,
    HealBudgetPort,
    HealEventOutboxPort,
    HealOutcomeMemoryPort,
    HealVerificationPort,
    TwinScenarioPort,
)

__all__ = [
    "AuthRegressionPort",
    "CascadePrecheckPort",
    "EmergencyStopPort",
    "ExecutionPort",
    "FakeHealOutcomeMemoryPort",
    "FakeTwinScenarioPort",
    "FencePort",
    "HealAdapterRegistryPort",
    "HealBudgetPort",
    "HealEventOutboxPort",
    "HealOutcomeMemoryPort",
    "HealVerificationPort",
    "HybridPolicyPort",
    "PhaseDependencyPort",
    "PrivilegeIsolationPort",
    "ReservationPort",
    "SecurityAuditPort",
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
        "CorrelationMemoryPort",
        "IncidentMemoryPort",
        "LearningFeedbackPort",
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

__all__ = sorted(set(__all__))
