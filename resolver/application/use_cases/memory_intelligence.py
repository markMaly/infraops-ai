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
from resolver.domain.contracts.events import InfrastructureEvent
from resolver.domain.contracts.memory import (
    BehaviorBaseline,
    CapacityForecastRecord,
    ConfidenceUncertaintyReport,
    EvidenceRecommendation,
    FingerprintRecurrenceObservation,
    HistoricalCorrelationFact,
    IncidentMemoryRecord,
    LearningFeedback,
    PredictiveSurfaceStatus,
    RCAKnowledgeEntry,
    RemediationOutcomeMemory,
    new_incident_memory,
    twin_dependent_predictive_statuses,
)
from resolver.capacity_prediction import forecast_capacity
from resolver.domain.contracts.memory_catalog_bridge import (
    incident_memory_event,
    incident_memory_to_catalog,
    rca_memory_event,
    rca_memory_to_catalog,
    remediation_to_knowledge_record,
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


@dataclass(frozen=True)
class BaselineAnomalyObservation:
    """Evidence-based anomaly vs captured baseline — no invented confidence."""

    asset_id: str
    metric: str
    observed_value: float
    baseline_median: float
    baseline_sample_count: int
    deviation_abs: float
    deviation_ratio: float | None
    anomalous: bool
    evidence_ids: tuple[str, ...]
    authority: str = "none"
    authorizes_physical_execution: bool = False
    invented_data: bool = False


@dataclass(frozen=True)
class KnowledgeRetrievalHit:
    """Bounded knowledge hit from remediation / RCA memory — advisory only."""

    kind: str
    subject_id: str
    fingerprint: str | None
    summary: str
    evidence_ids: tuple[str, ...]
    observed_at: float
    authority: str = "none"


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
        existing = self._store.get_incident(incident_id)
        if existing is not None:
            # Replay / duplicate ingest: keep durable id + opened_at.
            if fingerprint and fingerprint != existing.fingerprint:
                raise ValueError("incident_fingerprint_immutable")
            stamp = time.time() if now is None else float(now)
            record = IncidentMemoryRecord(
                id=existing.id,
                incident_id=existing.incident_id,
                fingerprint=existing.fingerprint,
                status=status or existing.status,
                severity=severity or existing.severity,
                summary=summary if summary else existing.summary,
                lifecycle=existing.lifecycle,
                opened_at=existing.opened_at,
                updated_at=stamp,
                evidence_ids=tuple(evidence_ids)
                if evidence_ids is not None
                else existing.evidence_ids,
                correlation_ids=tuple(correlation_ids)
                if correlation_ids is not None
                else existing.correlation_ids,
                evidence_class=existing.evidence_class,
            )
            return self._store.upsert_incident(record)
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
        """Honest DEPENDENCY_BLOCKED markers for twin-gated predictive surfaces (#31)."""
        return twin_dependent_predictive_statuses(now=now)

    def fingerprint_recurrence(
        self, fingerprint: str, *, now: float | None = None
    ) -> FingerprintRecurrenceObservation:
        """Observed fingerprint recurrence from incident memory — no invented probability."""
        stamp = time.time() if now is None else float(now)
        rows = sorted(
            self._store.list_by_fingerprint(fingerprint, limit=100),
            key=lambda r: r.opened_at,
        )
        evidence = tuple(r.id for r in rows)
        if len(rows) < 2:
            return FingerprintRecurrenceObservation(
                fingerprint=fingerprint,
                occurrence_count=len(rows),
                evidence_ids=evidence,
                status="insufficient",
                observed_at=stamp,
            )
        intervals = [
            float(rows[i].opened_at - rows[i - 1].opened_at) for i in range(1, len(rows))
        ]
        return FingerprintRecurrenceObservation(
            fingerprint=fingerprint,
            occurrence_count=len(rows),
            evidence_ids=evidence,
            interval_seconds=tuple(intervals),
            median_interval_seconds=float(statistics.median(intervals)),
            status="observed",
            observed_at=stamp,
        )

    def confidence_uncertainty_for_rca(
        self, incident_id: str, *, now: float | None = None
    ) -> ConfidenceUncertaintyReport:
        """Report RCA confidence only when an evidence-backed score exists."""
        stamp = time.time() if now is None else float(now)
        rows = list(self._store.list_rca(incident_id, limit=1))
        if not rows:
            subject = incident_id if incident_id else "rca_unavailable"
            return ConfidenceUncertaintyReport(
                subject_id=subject,
                subject_kind="rca",
                status="unavailable",
                evidence_ids=(),
                reason="rca_memory_unavailable",
                observed_at=stamp,
            )
        entry = rows[0]
        if entry.confidence is None or not entry.evidence_ids:
            return ConfidenceUncertaintyReport(
                subject_id=entry.id,
                subject_kind="rca",
                status="unavailable",
                evidence_ids=entry.evidence_ids,
                reason="confidence_or_evidence_missing",
                observed_at=stamp,
            )
        return ConfidenceUncertaintyReport(
            subject_id=entry.id,
            subject_kind="rca",
            status="available",
            evidence_ids=entry.evidence_ids,
            confidence=float(entry.confidence),
            reason="evidence_backed_rca_confidence",
            observed_at=stamp,
        )

    def forecast_capacity_from_samples(
        self,
        *,
        asset_id: str,
        metric: str,
        samples: Sequence[Sequence[float]],
        threshold: float,
        evidence_ids: Sequence[str],
        now: float | None = None,
    ) -> CapacityForecastRecord:
        """Persist sample-based capacity forecast — refuse empty/invented series."""
        if not evidence_ids:
            raise ValueError("capacity_evidence_required")
        stamp = time.time() if now is None else float(now)
        # Reuse fail-closed linear fit; does not call Prometheus.
        result = forecast_capacity(list(samples), threshold, stamp)
        record = CapacityForecastRecord(
            id=_id("cap"),
            asset_id=asset_id,
            metric=metric,
            threshold=float(threshold),
            status=str(result.get("status") or "insufficient_evidence"),
            sample_count=int(result.get("samples") or 0),
            evidence_ids=tuple(evidence_ids),
            current=result.get("current"),
            slope_percent_per_hour=result.get("slope_percent_per_hour"),
            eta_hours=result.get("eta_hours"),
            fit_r2=result.get("fit_r2"),
            observed_at=stamp,
            invented_data=False,
        )
        return self._store.upsert_capacity_forecast(record)

    def recommend_from_remediation_history(
        self, fingerprint: str, *, now: float | None = None
    ) -> tuple[EvidenceRecommendation, ...]:
        """Rank strategies by observed success rate — score only with enough evidence."""
        stamp = time.time() if now is None else float(now)
        remediations = list(self._store.list_remediations(fingerprint, limit=100))
        by_strategy: dict[str, list[RemediationOutcomeMemory]] = {}
        for rem in remediations:
            by_strategy.setdefault(rem.strategy_id, []).append(rem)
        ranked: list[tuple[float, EvidenceRecommendation]] = []
        for strategy_id, rows in by_strategy.items():
            successes = [r for r in rows if r.outcome == "success"]
            failures = [r for r in rows if r.outcome == "failure"]
            decided = successes + failures
            evidence: list[str] = []
            for row in decided:
                evidence.extend(row.evidence_ids)
            # Deduplicate evidence while preserving order.
            seen: set[str] = set()
            uniq_evidence: list[str] = []
            for eid in evidence:
                if eid in seen:
                    continue
                seen.add(eid)
                uniq_evidence.append(eid)
            if len(decided) < 2 or not uniq_evidence:
                # Fail closed: do not invent a score from sparse history.
                continue
            score = len(successes) / float(len(decided))
            rec = EvidenceRecommendation(
                id=_id("rec"),
                fingerprint=fingerprint,
                recommendation=f"Prefer strategy {strategy_id} based on verified history",
                evidence_ids=tuple(uniq_evidence[:64]),
                rank=1,
                score=round(score, 4),
                rationale=(
                    f"successes={len(successes)}; failures={len(failures)}; "
                    f"n={len(decided)}"
                ),
                observed_at=stamp,
            )
            self._store.upsert_recommendation(rec)
            ranked.append((score, rec))
        ranked.sort(key=lambda item: item[0], reverse=True)
        out: list[EvidenceRecommendation] = []
        for index, (_, rec) in enumerate(ranked, start=1):
            # Re-store with stable rank ordering for consumers.
            ordered = EvidenceRecommendation(
                id=rec.id,
                fingerprint=rec.fingerprint,
                recommendation=rec.recommendation,
                evidence_ids=rec.evidence_ids,
                rank=index,
                score=rec.score,
                rationale=rec.rationale,
                observed_at=rec.observed_at,
            )
            self._store.upsert_recommendation(ordered)
            out.append(ordered)
        return tuple(out)

    def observe_baseline_anomaly(
        self,
        *,
        asset_id: str,
        metric: str,
        observed_value: float,
        evidence_ids: Sequence[str],
        relative_threshold: float = 0.5,
    ) -> BaselineAnomalyObservation:
        """Compare an observed sample to a stored baseline — refuse without evidence/baseline."""
        if not evidence_ids:
            raise ValueError("anomaly_evidence_required")
        value = float(observed_value)
        if value != value:
            raise ValueError("observed_value_nan")
        baseline = self._store.get_baseline(asset_id, metric)
        if baseline is None:
            raise ValueError("baseline_unavailable")
        deviation = abs(value - baseline.median)
        ratio = None if baseline.median == 0 else deviation / abs(baseline.median)
        threshold = float(relative_threshold)
        if threshold != threshold or threshold < 0:
            raise ValueError("relative_threshold_invalid")
        anomalous = False
        if ratio is not None:
            anomalous = ratio >= threshold
        elif deviation > 0:
            # Zero median: absolute deviation with evidence is flagged, not scored.
            anomalous = True
        return BaselineAnomalyObservation(
            asset_id=asset_id,
            metric=metric,
            observed_value=value,
            baseline_median=baseline.median,
            baseline_sample_count=baseline.sample_count,
            deviation_abs=deviation,
            deviation_ratio=None if ratio is None else float(ratio),
            anomalous=anomalous,
            evidence_ids=tuple(evidence_ids),
        )

    def retrieve_knowledge(
        self, fingerprint: str, *, limit: int = 20
    ) -> tuple[KnowledgeRetrievalHit, ...]:
        """Retrieve remediation + RCA knowledge for a fingerprint — no invented ranks."""
        limit = max(1, min(int(limit), 50))
        hits: list[KnowledgeRetrievalHit] = []
        for rem in self._store.list_remediations(fingerprint, limit=limit):
            hits.append(
                KnowledgeRetrievalHit(
                    kind="remediation",
                    subject_id=rem.id,
                    fingerprint=rem.fingerprint,
                    summary=(
                        f"{rem.outcome}:{rem.strategy_id}"
                        + (f":{rem.failure_kind}" if rem.failure_kind else "")
                    ),
                    evidence_ids=rem.evidence_ids,
                    observed_at=rem.observed_at,
                )
            )
        for incident in self._store.list_by_fingerprint(fingerprint, limit=limit):
            for rca in self._store.list_rca(incident.incident_id, limit=limit):
                hits.append(
                    KnowledgeRetrievalHit(
                        kind="rca",
                        subject_id=rca.id,
                        fingerprint=fingerprint,
                        summary=rca.hypothesis[:256],
                        evidence_ids=rca.evidence_ids,
                        observed_at=rca.observed_at,
                    )
                )
        hits.sort(key=lambda h: h.observed_at, reverse=True)
        return tuple(hits[:limit])

    def project_incident_to_catalog(self, incident_id: str):
        """Map stored incident memory to Phase 2 IncidentRecord (compat)."""
        record = self._store.get_incident(incident_id)
        if record is None:
            raise ValueError("incident_memory_unavailable")
        return incident_memory_to_catalog(record)

    def project_rca_to_catalog(self, incident_id: str, *, require_confidence: bool = True):
        """Map latest RCA memory row to Phase 2 RCAResult — fail closed without score."""
        rows = list(self._store.list_rca(incident_id, limit=1))
        if not rows:
            raise ValueError("rca_memory_unavailable")
        entry = rows[0]
        if require_confidence and entry.confidence is None:
            raise ValueError("catalog_rca_requires_explicit_confidence")
        return rca_memory_to_catalog(entry)

    def project_remediation_knowledge(self, fingerprint: str):
        """Map remediation outcomes to Phase 2 KnowledgeRecord list."""
        return tuple(
            remediation_to_knowledge_record(rem)
            for rem in self._store.list_remediations(fingerprint)
        )

    def eda_events_for_fingerprint(self, fingerprint: str) -> tuple[InfrastructureEvent, ...]:
        """Build advisory InfrastructureEvents for EDA dual-write (authority=none)."""
        events: list[InfrastructureEvent] = []
        for incident in self._store.list_by_fingerprint(fingerprint):
            events.append(incident_memory_event(incident))
            for rca in self._store.list_rca(incident.incident_id):
                events.append(rca_memory_event(rca))
        for event in events:
            if event.get("authority") != "none":
                raise ValueError("memory_eda_authority_must_be_none")
        return tuple(events)

    def dual_write_eda_events(self, fingerprint: str, event_store) -> tuple[str, ...]:
        """Append memory projections to a Phase 2 SqliteEventStore. No physical writes."""
        appended: list[str] = []
        for event in self.eda_events_for_fingerprint(fingerprint):
            stored = event_store.append(event)
            event_id = stored.get("event_id") if isinstance(stored, dict) else None
            if not event_id:
                # Some stores return the event mapping; others may return sequence.
                event_id = event.get("event_id")
            if not event_id:
                raise ValueError("eda_append_missing_event_id")
            appended.append(str(event_id))
        return tuple(appended)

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


# Hermetic CI green on tip + unittest coverage → draft ACCEPTED. Live/NUC still NO-GO.
_HERMETIC_ACCEPTED = (
    "IMPLEMENTED AND VERIFIED (hermetic); ACCEPTED (draft); live NO-GO"
)


def memory_feature_honesty() -> Mapping[str, str]:
    """Phase 4 honesty matrix fragment for docs/audits."""
    return {
        "persistent_incident_memory": _HERMETIC_ACCEPTED,
        "historical_correlation_store": _HERMETIC_ACCEPTED,
        "rca_knowledge_base": _HERMETIC_ACCEPTED,
        "remediation_outcome_memory": _HERMETIC_ACCEPTED,
        "behavior_baselines_capture": _HERMETIC_ACCEPTED,
        "baseline_anomaly_observation": _HERMETIC_ACCEPTED,
        "fingerprint_recurrence_observation": _HERMETIC_ACCEPTED,
        "ai_confidence_uncertainty": _HERMETIC_ACCEPTED,
        "capacity_forecast_from_samples": _HERMETIC_ACCEPTED,
        "remediation_history_recommendations": _HERMETIC_ACCEPTED,
        "evidence_based_recommendations": _HERMETIC_ACCEPTED,
        "feedback_learning_hooks": _HERMETIC_ACCEPTED,
        "knowledge_retrieval": _HERMETIC_ACCEPTED,
        "phase2_catalog_bridge": _HERMETIC_ACCEPTED,
        "eda_memory_dual_write": _HERMETIC_ACCEPTED,
        "memory_evidence_port_int001": (
            "IMPLEMENTED (read-only Twin contract: correlation/recurrence/capacity)"
        ),
        "twin_predictive_adapters": (
            "INT-001 evidence-gated (#31 body + Memory DI wiring); unavailable without evidence"
        ),
        "topology_cascade_forecast": "unavailable without Twin graph evidence",
        "live_twin_recurrence_prediction": (
            "unavailable without Twin+Memory recurrence evidence"
        ),
        "capacity_impact_via_twin_graph": (
            "unavailable without Twin graph + Memory capacity evidence"
        ),
        "cross_site_blast_radius_forecast": "unavailable without Twin cross-site tags",
        "historical_incident_correlation": (
            "unavailable without Twin-overlapping Memory correlation evidence"
        ),
        "phase4_overall": "PARTIAL",
        "phase4_hermetic_ci_tip": (
            "READY ACCEPTED on 7386bb9e5b578d4c07eb287dacd9fe0f650f99d4 SUCCESS (24/24); "
            "INT-001 tip pending CI"
        ),
        "int001_workstream": "B — Memory DI into TwinPredictiveAdapter / Integration #39",
        "phase2_final_pass": "GRANTED",
        "physical_execution": "DISABLED",
        "draft_pr": "KEEP DRAFT — no merge/deploy",
        "depends_on_phase2_pr28": "SATISFIED (merged main b7e39a5 / tip 0e224e19)",
        "depends_on_phase3_twin_pr31": (
            "INT-001 tip baed20fb aligned; twin domain still draft #31 (not on main)"
        ),
    }
