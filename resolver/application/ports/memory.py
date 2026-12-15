"""Application ports for Phase 4 AI Memory — infrastructure implements these."""
from __future__ import annotations

from typing import Protocol, Sequence

from resolver.domain.contracts.memory import (
    BehaviorBaseline,
    CapacityForecastRecord,
    EvidenceRecommendation,
    HistoricalCorrelationFact,
    IncidentMemoryRecord,
    LearningFeedback,
    RCAKnowledgeEntry,
    RemediationOutcomeMemory,
)


class IncidentMemoryPort(Protocol):
    def upsert_incident(self, record: IncidentMemoryRecord) -> IncidentMemoryRecord: ...

    def get_incident(self, incident_id: str) -> IncidentMemoryRecord | None: ...

    def list_by_fingerprint(
        self, fingerprint: str, *, limit: int = 20
    ) -> Sequence[IncidentMemoryRecord]: ...


class CorrelationMemoryPort(Protocol):
    def upsert_correlation(self, fact: HistoricalCorrelationFact) -> HistoricalCorrelationFact: ...

    def list_correlations(
        self, key: str, *, limit: int = 50
    ) -> Sequence[HistoricalCorrelationFact]: ...


class RCAKnowledgePort(Protocol):
    def upsert_rca(self, entry: RCAKnowledgeEntry) -> RCAKnowledgeEntry: ...

    def list_rca(self, incident_id: str, *, limit: int = 20) -> Sequence[RCAKnowledgeEntry]: ...


class RemediationMemoryPort(Protocol):
    def record_remediation(self, record: RemediationOutcomeMemory) -> RemediationOutcomeMemory: ...

    def list_remediations(
        self, fingerprint: str, *, limit: int = 50
    ) -> Sequence[RemediationOutcomeMemory]: ...


class BehaviorBaselinePort(Protocol):
    def upsert_baseline(self, baseline: BehaviorBaseline) -> BehaviorBaseline: ...

    def get_baseline(self, asset_id: str, metric: str) -> BehaviorBaseline | None: ...


class RecommendationPort(Protocol):
    def upsert_recommendation(
        self, recommendation: EvidenceRecommendation
    ) -> EvidenceRecommendation: ...

    def list_recommendations(
        self, fingerprint: str, *, limit: int = 10
    ) -> Sequence[EvidenceRecommendation]: ...


class LearningFeedbackPort(Protocol):
    def record_feedback(self, feedback: LearningFeedback) -> LearningFeedback: ...

    def list_feedback(
        self, subject_id: str, *, limit: int = 50
    ) -> Sequence[LearningFeedback]: ...


class CapacityForecastPort(Protocol):
    def upsert_capacity_forecast(
        self, record: CapacityForecastRecord
    ) -> CapacityForecastRecord: ...

    def get_capacity_forecast(
        self, asset_id: str, metric: str
    ) -> CapacityForecastRecord | None: ...


class MemoryStorePort(
    IncidentMemoryPort,
    CorrelationMemoryPort,
    RCAKnowledgePort,
    RemediationMemoryPort,
    BehaviorBaselinePort,
    RecommendationPort,
    LearningFeedbackPort,
    CapacityForecastPort,
    Protocol,
):
    """Aggregate port for hermetic Phase 4 memory persistence."""

    def ensure_schema(self) -> None: ...
