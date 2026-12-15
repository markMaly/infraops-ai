"""Phase 4 AI Memory use cases — advisory orchestration over memory ports.

Does not call execution admission. Does not fabricate predictions or confidence.
Twin-dependent predictive surfaces are reported as BLOCKED/PARTIAL honestly.
"""
from __future__ import annotations

import statistics
import time
import uuid
from dataclasses import dataclass
from typing import Mapping, Sequence

from resolver.application.ports.memory import MemoryStorePort
from resolver.domain.contracts.memory import (
    BehaviorBaseline,
    EvidenceRecommendation,
    HistoricalCorrelationFact,
    IncidentMemoryRecord,
    LearningFeedback,
    PredictiveSurfaceStatus,
    RCAKnowledgeEntry,
    RemediationOutcomeMemory,
    new_incident_memory,
    twin_dependent_predictive_statuses,
)


def _id(prefix: str) -> str:
    return f"{prefix}_{uuid.uuid4().hex}"


@dataclass(frozen=True)
class MemoryIntelligenceSnapshot:
    """Aggregated advisory snapshot — authority always none."""

    incidents: tuple[IncidentMemoryRecord, ...]
    correlations: tuple[HistoricalCorrelationFact, ...]
    rca: tuple[RCAKnowledgeEntry, ...]
    remediations: tuple[RemediationOutcomeMemory, ...]
    recommendations: tuple[EvidenceRecommendation, ...]
    feedback: tuple[LearningFeedback, ...]
    predictive_surfaces: tuple[PredictiveSurfaceStatus, ...]
    authority: str = "none"
    authorizes_physical_execution: bool = False
    automatic_write: bool = False


class MemoryIntelligenceService:
    """Application service for Phase 4 memory write/read paths."""

    def __init__(self, store: MemoryStorePort):
        self._store = store

    def remember_incident(
        self,
        *,
        incident_id: str,
        fingerprint: str,
        status: str,
        severity: str = "unknown",
        summary: str = "",
        evidence_ids: Sequence[str] | None = None,
        correlation_ids: Sequence[str] | None = None,
        now: float | None = None,
    ) -> IncidentMemoryRecord:
        record = new_incident_memory(
            incident_id=incident_id,
            fingerprint=fingerprint,
            status=status,
            severity=severity,
            summary=summary,
            evidence_ids=evidence_ids,
            correlation_ids=correlation_ids,
            now=now,
        )
        return self._store.upsert_incident(record)

    def record_correlation(
        self,
        *,
        left_key: str,
        right_key: str,
        relation: str,
        support_count: int,
        evidence_ids: Sequence[str],
        confidence: float | None = None,
        first_seen_at: float | None = None,
        last_seen_at: float | None = None,
    ) -> HistoricalCorrelationFact:
        if not evidence_ids:
            raise ValueError("correlation_evidence_required")
        stamp = time.time() if last_seen_at is None else float(last_seen_at)
        first = stamp if first_seen_at is None else float(first_seen_at)
        fact = HistoricalCorrelationFact(
            id=_id("corr"),
            left_key=left_key,
            right_key=right_key,
            relation=relation,
            support_count=support_count,
            first_seen_at=first,
            last_seen_at=stamp,
            evidence_ids=tuple(evidence_ids),
            confidence=confidence,
        )
        return self._store.upsert_correlation(fact)

    def record_rca(
        self,
        *,
        incident_id: str,
        hypothesis: str,
        evidence_ids: Sequence[str],
        confidence: float | None = None,
        source: str = "operator",
        confirmed: bool = False,
        now: float | None = None,
    ) -> RCAKnowledgeEntry:
        entry = RCAKnowledgeEntry(
            id=_id("rca"),
            incident_id=incident_id,
            hypothesis=hypothesis,
            evidence_ids=tuple(evidence_ids),
            confidence=confidence,
            source=source,
            confirmed=confirmed,
            observed_at=time.time() if now is None else float(now),
        )
        return self._store.upsert_rca(entry)

    def record_remediation_outcome(
        self,
        *,
        fingerprint: str,
        strategy_id: str,
        outcome: str,
        evidence_ids: Sequence[str],
        failure_kind: str | None = None,
        runbook: str | None = None,
        duration_seconds: float | None = None,
        now: float | None = None,
    ) -> RemediationOutcomeMemory:
        record = RemediationOutcomeMemory(
            id=_id("rem"),
            fingerprint=fingerprint,
            strategy_id=strategy_id,
            outcome=outcome,  # type: ignore[arg-type]
            evidence_ids=tuple(evidence_ids),
            failure_kind=failure_kind,
            runbook=runbook,
            duration_seconds=duration_seconds,
            observed_at=time.time() if now is None else float(now),
        )
        return self._store.record_remediation(record)

    def capture_behavior_baseline(
        self,
        *,
        asset_id: str,
        metric: str,
        samples: Sequence[float],
        window_seconds: int,
        unit: str | None = None,
        now: float | None = None,
    ) -> BehaviorBaseline:
        """Capture baseline from observed samples only — refuse empty/invented series."""
        if not isinstance(samples, (list, tuple)) or len(samples) < 1:
            raise ValueError("baseline_samples_required")
        values: list[float] = []
        for raw in samples:
            value = float(raw)
            if value != value:
                raise ValueError("baseline_sample_nan")
            values.append(value)
        values.sort()
        median = statistics.median(values)
        p95 = None
        if len(values) >= 5:
            idx = min(len(values) - 1, max(0, int(round(0.95 * (len(values) - 1)))))
            p95 = values[idx]
        baseline = BehaviorBaseline(
            id=_id("base"),
            asset_id=asset_id,
            metric=metric,
            window_seconds=window_seconds,
            sample_count=len(values),
            median=float(median),
            p95=None if p95 is None else float(p95),
            unit=unit,
            observed_at=time.time() if now is None else float(now),
            invented_data=False,
        )
        return self._store.upsert_baseline(baseline)

    def recommend_from_evidence(
        self,
        *,
        fingerprint: str,
        recommendation: str,
        evidence_ids: Sequence[str],
        rank: int = 1,
        score: float | None = None,
        rationale: str = "",
        now: float | None = None,
    ) -> EvidenceRecommendation:
        if not evidence_ids:
            raise ValueError("recommendation_evidence_required")
        # Fail closed: scores without evidence are refused by the contract;
        # here we also refuse fabricating a default score when omitted.
        item = EvidenceRecommendation(
            id=_id("rec"),
            fingerprint=fingerprint,
            recommendation=recommendation,
            evidence_ids=tuple(evidence_ids),
            rank=rank,
            score=score,
            rationale=rationale,
            observed_at=time.time() if now is None else float(now),
        )
        return self._store.upsert_recommendation(item)

    def record_learning_feedback(
        self,
        *,
        subject_id: str,
        subject_kind: str,
        verdict: str,
        note: str = "",
        now: float | None = None,
    ) -> LearningFeedback:
        feedback = LearningFeedback(
            id=_id("fb"),
            subject_id=subject_id,
            subject_kind=subject_kind,
            verdict=verdict,  # type: ignore[arg-type]
            note=note,
            observed_at=time.time() if now is None else float(now),
        )
        return self._store.record_feedback(feedback)

    def predictive_surface_readiness(
        self, now: float | None = None
    ) -> tuple[PredictiveSurfaceStatus, ...]:
        """Honest BLOCKED markers for twin-gated predictive surfaces."""
        return twin_dependent_predictive_statuses(now=now)

    def snapshot_for_fingerprint(
        self, fingerprint: str, *, now: float | None = None
    ) -> MemoryIntelligenceSnapshot:
        incidents = tuple(self._store.list_by_fingerprint(fingerprint))
        remediations = tuple(self._store.list_remediations(fingerprint))
        recommendations = tuple(self._store.list_recommendations(fingerprint))
        correlations: list[HistoricalCorrelationFact] = []
        rca_rows: list[RCAKnowledgeEntry] = []
        feedback_rows: list[LearningFeedback] = []
        for incident in incidents:
            correlations.extend(self._store.list_correlations(incident.incident_id))
            correlations.extend(self._store.list_correlations(incident.fingerprint))
            rca_rows.extend(self._store.list_rca(incident.incident_id))
            feedback_rows.extend(self._store.list_feedback(incident.id))
        for rem in remediations:
            feedback_rows.extend(self._store.list_feedback(rem.id))
        # Deduplicate correlations by id while preserving order.
        seen: set[str] = set()
        unique_corr: list[HistoricalCorrelationFact] = []
        for fact in correlations:
            if fact.id in seen:
                continue
            seen.add(fact.id)
            unique_corr.append(fact)
        return MemoryIntelligenceSnapshot(
            incidents=incidents,
            correlations=tuple(unique_corr),
            rca=tuple(rca_rows),
            remediations=remediations,
            recommendations=recommendations,
            feedback=tuple(feedback_rows),
            predictive_surfaces=self.predictive_surface_readiness(now=now),
        )


def memory_feature_honesty() -> Mapping[str, str]:
    """Phase 4 honesty matrix fragment for docs/audits."""
    return {
        "persistent_incident_memory": "IMPLEMENTED BUT NOT VERIFIED",
        "historical_correlation_store": "IMPLEMENTED BUT NOT VERIFIED",
        "rca_knowledge_base": "IMPLEMENTED BUT NOT VERIFIED",
        "remediation_outcome_memory": "IMPLEMENTED BUT NOT VERIFIED",
        "behavior_baselines_capture": "IMPLEMENTED BUT NOT VERIFIED",
        "evidence_based_recommendations": "IMPLEMENTED BUT NOT VERIFIED",
        "feedback_learning_hooks": "IMPLEMENTED BUT NOT VERIFIED",
        "topology_cascade_forecast": "BLOCKED",
        "live_twin_recurrence_prediction": "BLOCKED",
        "capacity_impact_via_twin_graph": "BLOCKED",
        "cross_site_blast_radius_forecast": "BLOCKED",
        "phase4_overall": "PARTIAL",
        "physical_execution": "DISABLED",
        "depends_on_phase2_pr28": "NO",
        "depends_on_phase3_twin": "PARTIAL (predictive surfaces only)",
    }
