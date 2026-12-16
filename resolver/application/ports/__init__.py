"""Application ports (dependency inversion boundaries).

Additive union policy (P2 + Phase 4 memory + Phase 6 healing + optional twin):
- Always export recovery (P2) + self-healing (P6) ports.
- Memory ports (Phase 4 PR #30) exported when ``ports.memory`` is present.
- Twin ports (Phase 3 PR #31) exported when ``ports.twin`` is present.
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
    BlockedHealDeviceAdapter,
    CascadePrecheckPort,
    CascadeProtectionHealAdapter,
    HealAdapterRegistryPort,
    HealBudgetPort,
    HealDeviceAdapterPort,
    HealDeviceAdapterRouter,
    HealEventOutboxPort,
    HealOutcomeMemoryPort,
    HealSandboxStorePort,
    HealVerificationPort,
    ProbeHealVerificationPort,
    TwinScenarioPort,
    UnavailableHealOutcomeMemoryPort,
    UnavailableTwinScenarioPort,
)

__all__ = [
    "BlockedHealDeviceAdapter",
    "CascadePrecheckPort",
    "CascadeProtectionHealAdapter",
    "EmergencyStopPort",
    "ExecutionPort",
    "FencePort",
    "HealAdapterRegistryPort",
    "HealBudgetPort",
    "HealDeviceAdapterPort",
    "HealDeviceAdapterRouter",
    "HealEventOutboxPort",
    "HealOutcomeMemoryPort",
    "HealSandboxStorePort",
    "HealVerificationPort",
    "ProbeHealVerificationPort",
    "ReservationPort",
    "TwinScenarioPort",
    "UnavailableHealOutcomeMemoryPort",
    "UnavailableTwinScenarioPort",
    "VerificationPort",
]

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
        *__all__,
        "BehaviorBaselinePort",
        "CorrelationMemoryPort",
        "IncidentMemoryPort",
        "LearningFeedbackPort",
        "MemoryStorePort",
        "RCAKnowledgePort",
        "RecommendationPort",
        "RemediationMemoryPort",
    ]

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

__all__ = sorted(set(__all__))
