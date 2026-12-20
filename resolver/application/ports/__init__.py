"""Application ports (dependency inversion boundaries).

Union policy (P2-COMPAT / Phase 4 / Phase 3):
- Always export recovery (P2) + memory (P4) ports.
- Twin ports (Phase 3 PR #31) are exported only when ``ports.twin`` is present
  on the same tree. #30 alone does not import or hide a missing Twin module.
  Pair-fold with #31 supplies ``resolver.application.ports.twin``.
"""
from __future__ import annotations

from .memory import (
    BehaviorBaselinePort,
    CapacityForecastPort,
    CorrelationMemoryPort,
    IncidentMemoryPort,
    LearningFeedbackPort,
    MemoryEvidencePort,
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
from .twin_predictive_memory import (
    TwinCapacityMemoryPort,
    TwinCorrelationMemoryPort,
    TwinIncidentMemoryPort,
    TwinPredictiveIntelligencePort,
    TwinPredictiveMemoryPort,
)

__all__ = [
    "BehaviorBaselinePort",
    "CapacityForecastPort",
    "CorrelationMemoryPort",
    "EmergencyStopPort",
    "ExecutionPort",
    "FencePort",
    "IncidentMemoryPort",
    "LearningFeedbackPort",
    "MemoryEvidencePort",
    "MemoryStorePort",
    "RCAKnowledgePort",
    "RecommendationPort",
    "RemediationMemoryPort",
    "ReservationPort",
    "TwinCapacityMemoryPort",
    "TwinCorrelationMemoryPort",
    "TwinIncidentMemoryPort",
    "TwinPredictiveIntelligencePort",
    "TwinPredictiveMemoryPort",
    "VerificationPort",
]
