"""Application ports (dependency inversion boundaries).

Union policy (P2-COMPAT / Phase 4 / Phase 3):
- Always export recovery (P2) + memory (P4) ports.
- Twin ports (Phase 3 PR #31) are exported only when ``ports.twin`` is present.
  Until #31 lands on main this remains DEPENDENCY_BLOCKED — no fabricated twin APIs.
  Twin is loaded via importlib so static architecture scanning does not require the module.
"""
from __future__ import annotations

import importlib

from .memory import (
    BehaviorBaselinePort,
    CorrelationMemoryPort,
    IncidentMemoryPort,
    LearningFeedbackPort,
    MemoryStorePort,
    RCAKnowledgePort,
    RecommendationPort,
    RemediationMemoryPort,
)
from .recovery import (
    EmergencyStopPort,
    ExecutionPort,
    FencePort,
    ReservationPort,
    VerificationPort,
)
from .twin import (
    TwinAdapterProbePort,
    TwinDiscoveryPort,
    TwinEventSourcePort,
    TwinStateStorePort,
    TwinTopologyPort,
)

__all__ = [
    "BehaviorBaselinePort",
    "CorrelationMemoryPort",
    "EmergencyStopPort",
    "ExecutionPort",
    "FencePort",
    "IncidentMemoryPort",
    "LearningFeedbackPort",
    "MemoryStorePort",
    "RCAKnowledgePort",
    "RecommendationPort",
    "RemediationMemoryPort",
    "ReservationPort",
    "VerificationPort",
    "TwinAdapterProbePort",
    "TwinDiscoveryPort",
    "TwinEventSourcePort",
    "TwinStateStorePort",
    "TwinTopologyPort",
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
