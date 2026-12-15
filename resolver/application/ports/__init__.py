"""Application ports (dependency inversion boundaries).

Additive union policy (P2 + Phase 4 memory + Phase 6 healing + optional twin):
- Always export recovery (P2) + self-healing (P6) ports.
- Memory ports (Phase 4 PR #30) exported when ``ports.memory`` is present.
- Twin ports (Phase 3 PR #31) exported when ``ports.twin`` is present.
  Soft-loaded via importlib so static architecture scanning does not require
  absent modules; no fabricated twin/memory APIs when DEPENDENCY_BLOCKED.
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
    "ReservationPort",
    "TwinScenarioPort",
    "VerificationPort",
]

# Optional Phase 4 memory ports — present on PR #30 tip, absent on main today.
try:
    _memory = importlib.import_module("resolver.application.ports.memory")
except ImportError:
    _memory = None
else:
    BehaviorBaselinePort = _memory.BehaviorBaselinePort
    CorrelationMemoryPort = _memory.CorrelationMemoryPort
    IncidentMemoryPort = _memory.IncidentMemoryPort
    LearningFeedbackPort = _memory.LearningFeedbackPort
    MemoryStorePort = _memory.MemoryStorePort
    RCAKnowledgePort = _memory.RCAKnowledgePort
    RecommendationPort = _memory.RecommendationPort
    RemediationMemoryPort = _memory.RemediationMemoryPort
    __all__ = [
        "BehaviorBaselinePort",
        "CascadePrecheckPort",
        "CorrelationMemoryPort",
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
        "IncidentMemoryPort",
        "LearningFeedbackPort",
        "MemoryStorePort",
        "RCAKnowledgePort",
        "RecommendationPort",
        "RemediationMemoryPort",
        "ReservationPort",
        "TwinScenarioPort",
        "VerificationPort",
    ]

# Optional Phase 3 twin ports — present on PR #31 tip, absent on main today.
try:
    _twin = importlib.import_module("resolver.application.ports.twin")
except ImportError:
    _twin = None
else:
    TwinAdapterProbePort = _twin.TwinAdapterProbePort
    TwinDiscoveryPort = _twin.TwinDiscoveryPort
    TwinEventSourcePort = _twin.TwinEventSourcePort
    TwinStateStorePort = _twin.TwinStateStorePort
    TwinTopologyPort = _twin.TwinTopologyPort
    __all__ = [
        *__all__,
        "TwinAdapterProbePort",
        "TwinDiscoveryPort",
        "TwinEventSourcePort",
        "TwinStateStorePort",
        "TwinTopologyPort",
    ]

# Stable alphabetical __all__ (stack-friendly additive union).
__all__ = sorted(set(__all__))
