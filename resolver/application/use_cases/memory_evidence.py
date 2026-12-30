"""INT-001 Memory evidence façade for Digital Twin / Integration #39.

Read-only retrieves over jarvis-memory-v1. Honest unavailable when missing.
Does not own twin topology; does not fabricate cascade/blast/confidence.
"""
from __future__ import annotations

import time
from typing import Sequence

from resolver.application.ports.memory import MemoryStorePort
from resolver.application.use_cases.memory_intelligence import MemoryIntelligenceService
from resolver.domain.contracts.twin_memory_evidence import (
    CapacityHistoryEvidence,
    HistoricalCorrelationEvidence,
    RecurrenceEvidence,
    TwinMemoryEvidenceBundle,
)


class MemoryEvidenceService:
    """Implements MemoryEvidencePort against a durable MemoryStorePort."""

    def __init__(self, store: MemoryStorePort):
        self._store = store
        self._intel = MemoryIntelligenceService(store)

    def historical_correlation(
        self, key: str, *, limit: int = 50, now: float | None = None
    ) -> HistoricalCorrelationEvidence:
        stamp = time.time() if now is None else float(now)
        key_text = str(key or "").strip()
        if not key_text:
            return HistoricalCorrelationEvidence(
                query_key="missing",
                status="unavailable",
                reason="correlation_key_required",
                observed_at=stamp,
            )
        rows = tuple(self._store.list_correlations(key_text, limit=limit))
        if not rows:
            return HistoricalCorrelationEvidence(
                query_key=key_text,
                status="unavailable",
                reason="no_correlation_facts",
                observed_at=stamp,
            )
        return HistoricalCorrelationEvidence(
            query_key=key_text,
            status="available",
            correlations=rows,
            reason="observed_correlation_facts",
            observed_at=stamp,
        )

    def recurrence_evidence(
        self, fingerprint: str, *, now: float | None = None
    ) -> RecurrenceEvidence:
        stamp = time.time() if now is None else float(now)
        fp = str(fingerprint or "").strip()
        if not fp:
            return RecurrenceEvidence(
                fingerprint="missing",
                status="unavailable",
                reason="fingerprint_required",
                observed_at=stamp,
            )
        observation = self._intel.fingerprint_recurrence(fp, now=stamp)
        incidents = tuple(self._store.list_by_fingerprint(fp, limit=100))
        if observation.status == "insufficient":
            return RecurrenceEvidence(
                fingerprint=fp,
                status="insufficient",
                observation=observation,
                incidents=incidents,
                reason="fewer_than_two_incident_memory_rows",
                observed_at=stamp,
            )
        return RecurrenceEvidence(
            fingerprint=fp,
            status="available",
            observation=observation,
            incidents=incidents,
            reason="observed_fingerprint_recurrence",
            observed_at=stamp,
        )

    def capacity_history(
        self, asset_id: str, metric: str, *, now: float | None = None
    ) -> CapacityHistoryEvidence:
        stamp = time.time() if now is None else float(now)
        asset = str(asset_id or "").strip()
        metric_name = str(metric or "").strip()
        if not asset or not metric_name:
            return CapacityHistoryEvidence(
                asset_id=asset or "missing",
                metric=metric_name or "missing",
                status="unavailable",
                reason="asset_and_metric_required",
                observed_at=stamp,
            )
        forecast = self._store.get_capacity_forecast(asset, metric_name)
        baseline = self._store.get_baseline(asset, metric_name)
        if forecast is None and baseline is None:
            return CapacityHistoryEvidence(
                asset_id=asset,
                metric=metric_name,
                status="unavailable",
                reason="no_capacity_forecast_or_baseline",
                observed_at=stamp,
            )
        if forecast is not None and forecast.status == "insufficient_evidence" and baseline is None:
            return CapacityHistoryEvidence(
                asset_id=asset,
                metric=metric_name,
                status="insufficient",
                forecast=forecast,
                baseline=None,
                reason="capacity_fit_insufficient_evidence",
                observed_at=stamp,
            )
        return CapacityHistoryEvidence(
            asset_id=asset,
            metric=metric_name,
            status="available",
            forecast=forecast,
            baseline=baseline,
            reason="observed_capacity_or_baseline",
            observed_at=stamp,
        )

    def evidence_bundle(
        self,
        fingerprint: str,
        *,
        capacity_keys: Sequence[tuple[str, str]] | None = None,
        now: float | None = None,
    ) -> TwinMemoryEvidenceBundle:
        stamp = time.time() if now is None else float(now)
        fp = str(fingerprint or "").strip() or "missing"
        correlation = self.historical_correlation(fp, now=stamp)
        # Also try incident ids from recurrence incidents as alternate correlation keys.
        recurrence = self.recurrence_evidence(fp, now=stamp)
        if correlation.status == "unavailable" and recurrence.incidents:
            merged = []
            seen = set()
            for incident in recurrence.incidents:
                for fact in self._store.list_correlations(incident.incident_id, limit=50):
                    if fact.id in seen:
                        continue
                    seen.add(fact.id)
                    merged.append(fact)
            if merged:
                correlation = HistoricalCorrelationEvidence(
                    query_key=fp,
                    status="available",
                    correlations=tuple(merged),
                    reason="correlated_via_incident_memory_ids",
                    observed_at=stamp,
                )
        capacity_rows: list[CapacityHistoryEvidence] = []
        for asset_id, metric in capacity_keys or ():
            capacity_rows.append(self.capacity_history(asset_id, metric, now=stamp))
        return TwinMemoryEvidenceBundle(
            fingerprint=fp,
            correlation=correlation,
            recurrence=recurrence,
            capacity=tuple(capacity_rows),
            observed_at=stamp,
        )
