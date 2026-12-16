"""INT-001 Twin ↔ Memory evidence packs (read-only, fail-closed).

Twin consumes these packs via MemoryEvidencePort. Missing evidence yields
status=unavailable — never fabricated forecasts, confidence, or topology.
Physical execution is never authorized.
"""
from __future__ import annotations

import time
from dataclasses import dataclass, field
from typing import Literal

from resolver.domain.contracts.memory import (
    BehaviorBaseline,
    CapacityForecastRecord,
    FingerprintRecurrenceObservation,
    HistoricalCorrelationFact,
    IncidentMemoryRecord,
    MEMORY_SCHEMA_VERSION,
)

EvidenceAvailability = Literal["available", "unavailable", "insufficient"]


def _ts(value: float | None) -> float:
    stamp = time.time() if value is None else float(value)
    if stamp != stamp or stamp < 0:
        raise ValueError("timestamp_invalid")
    return stamp


@dataclass(frozen=True)
class HistoricalCorrelationEvidence:
    """Historical incident correlation retrieve for Twin composition."""

    query_key: str
    status: EvidenceAvailability
    correlations: tuple[HistoricalCorrelationFact, ...] = ()
    reason: str = ""
    observed_at: float = field(default_factory=time.time)
    authority: str = "none"
    authorizes_physical_execution: bool = False
    invented_data: bool = False
    schema_version: str = MEMORY_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.status not in ("available", "unavailable", "insufficient"):
            raise ValueError("evidence_status_invalid")
        if self.authority != "none":
            raise ValueError("memory_authority_must_be_none")
        if self.authorizes_physical_execution or self.invented_data:
            raise ValueError("fabricated_or_physical_forbidden")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        if self.status == "available" and not self.correlations:
            raise ValueError("available_requires_correlations")
        if self.status != "available" and self.correlations:
            raise ValueError("unavailable_must_omit_correlations")


@dataclass(frozen=True)
class RecurrenceEvidence:
    """Fingerprint recurrence evidence for Twin — not a twin-topology forecast."""

    fingerprint: str
    status: EvidenceAvailability
    observation: FingerprintRecurrenceObservation | None = None
    incidents: tuple[IncidentMemoryRecord, ...] = ()
    reason: str = ""
    observed_at: float = field(default_factory=time.time)
    authority: str = "none"
    authorizes_physical_execution: bool = False
    invented_probability: bool = False
    schema_version: str = MEMORY_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.status not in ("available", "unavailable", "insufficient"):
            raise ValueError("evidence_status_invalid")
        if self.authority != "none":
            raise ValueError("memory_authority_must_be_none")
        if self.authorizes_physical_execution or self.invented_probability:
            raise ValueError("fabricated_or_physical_forbidden")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        if self.status == "available":
            if self.observation is None or self.observation.status != "observed":
                raise ValueError("available_requires_observed_recurrence")
        if self.status in ("unavailable", "insufficient") and self.observation is not None:
            if self.observation.status == "observed" and self.status == "unavailable":
                raise ValueError("unavailable_with_observed_recurrence")


@dataclass(frozen=True)
class CapacityHistoryEvidence:
    """Capacity forecast + baseline history signals for Twin graph composition."""

    asset_id: str
    metric: str
    status: EvidenceAvailability
    forecast: CapacityForecastRecord | None = None
    baseline: BehaviorBaseline | None = None
    reason: str = ""
    observed_at: float = field(default_factory=time.time)
    authority: str = "none"
    authorizes_physical_execution: bool = False
    invented_data: bool = False
    schema_version: str = MEMORY_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.status not in ("available", "unavailable", "insufficient"):
            raise ValueError("evidence_status_invalid")
        if self.authority != "none":
            raise ValueError("memory_authority_must_be_none")
        if self.authorizes_physical_execution or self.invented_data:
            raise ValueError("fabricated_or_physical_forbidden")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
        if self.status == "available" and self.forecast is None and self.baseline is None:
            raise ValueError("available_requires_forecast_or_baseline")
        if self.status == "unavailable" and (self.forecast is not None or self.baseline is not None):
            raise ValueError("unavailable_must_omit_capacity_rows")


@dataclass(frozen=True)
class TwinMemoryEvidenceBundle:
    """Composite INT-001 pack Twin may request for an incident fingerprint."""

    fingerprint: str
    correlation: HistoricalCorrelationEvidence
    recurrence: RecurrenceEvidence
    capacity: tuple[CapacityHistoryEvidence, ...] = ()
    twin_topology_status: str = "DEPENDENCY_BLOCKED"
    twin_topology_reason: str = (
        "DEPENDENCY_BLOCKED: Twin topology composition is Twin-owned; "
        "Memory supplies evidence packs only — no fabricated cascade/blast."
    )
    observed_at: float = field(default_factory=time.time)
    authority: str = "none"
    authorizes_physical_execution: bool = False
    schema_version: str = MEMORY_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.authority != "none":
            raise ValueError("memory_authority_must_be_none")
        if self.authorizes_physical_execution:
            raise ValueError("memory_physical_execution_forbidden")
        object.__setattr__(self, "observed_at", _ts(self.observed_at))
