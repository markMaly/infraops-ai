"""INT-001 — Memory ports consumed by TwinPredictiveAdapter (duck-typed).

Phase 4 implements these via SqliteMemoryStore / MemoryIntelligenceService.
Phase 3 #31 never invents memory rows; missing port → honest unavailable.
"""
from __future__ import annotations

from typing import Any, Protocol, Sequence


class TwinIncidentMemoryPort(Protocol):
    def list_by_fingerprint(
        self, fingerprint: str, *, limit: int = 20
    ) -> Sequence[Any]: ...


class TwinCorrelationMemoryPort(Protocol):
    def list_correlations(self, key: str, *, limit: int = 50) -> Sequence[Any]: ...


class TwinCapacityMemoryPort(Protocol):
    def get_capacity_forecast(self, asset_id: str, metric: str) -> Any | None: ...


class TwinPredictiveMemoryPort(
    TwinIncidentMemoryPort,
    TwinCorrelationMemoryPort,
    TwinCapacityMemoryPort,
    Protocol,
):
    """Aggregate memory reads for twin-gated predictive surfaces."""


class TwinPredictiveIntelligencePort(Protocol):
    """Optional higher-level Phase 4 intelligence façade."""

    def fingerprint_recurrence(self, fingerprint: str, *, now: float | None = None) -> Any: ...
