"""Application ports for Phase 9 incident intelligence — dependency inversion."""
from __future__ import annotations

from typing import Any, Mapping, Protocol, Sequence

from resolver.domain.contracts.incident_ops import (
    CausalRCARead,
    CorrelationClusterView,
    GrafanaIncidentHonesty,
)


class IncidentFeedPort(Protocol):
    """Read-only open-incident feed (test double or inbox adapter)."""

    def list_open_incidents(self, *, now: float | None = None) -> Sequence[Mapping[str, Any]]:
        ...


class GrafanaProbePort(Protocol):
    """Read-only Grafana availability probe — never invents healthy zeros."""

    def probe(self, *, now: float | None = None) -> Mapping[str, Any]:
        ...


class IncidentEventPublishPort(Protocol):
    """Optional EDA publish — fail closed / no-op when bus absent."""

    def publish(self, event: Mapping[str, Any]) -> None:
        ...


class IncidentIntelligencePort(Protocol):
    """Aggregate read surface for correlator + causal RCA + Grafana honesty."""

    def correlate(self, *, now: float | None = None) -> Sequence[CorrelationClusterView]:
        ...

    def rca_read(
        self,
        incident_id: str,
        context: Mapping[str, Any],
        *,
        now: float | None = None,
    ) -> Sequence[CausalRCARead]:
        ...

    def grafana_honesty(self, *, now: float | None = None) -> GrafanaIncidentHonesty:
        ...
