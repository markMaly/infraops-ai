"""Application ports (dependency inversion boundaries)."""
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
from .twin import (
    TwinAdapterProbePort,
    TwinDiscoveryPort,
    TwinEventSourcePort,
    TwinStateStorePort,
    TwinTopologyPort,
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
    "IncidentMemoryPort",
    "LearningFeedbackPort",
    "MemoryEvidencePort",
    "MemoryStorePort",
    "RCAKnowledgePort",
    "RecommendationPort",
    "RemediationMemoryPort",
    "TwinCapacityMemoryPort",
    "TwinCorrelationMemoryPort",
    "TwinIncidentMemoryPort",
    "TwinPredictiveIntelligencePort",
    "TwinPredictiveMemoryPort",

    "EmergencyStopPort",
    "ExecutionPort",
    "FencePort",
    "ReservationPort",
    "VerificationPort",
    "TwinAdapterProbePort",
    "TwinDiscoveryPort",
    "TwinEventSourcePort",
    "TwinStateStorePort",
    "TwinTopologyPort",
]
