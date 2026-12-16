"""Application ports for Phase 5 Network Intelligence.

INT-002: Twin and Memory ports return evidence-based results when contracts are
satisfied; honest unavailable when missing. Never fabricate forecasts or mutate.
"""
from __future__ import annotations

from typing import Any, Mapping, Protocol, Sequence

from resolver.domain.contracts.events import InfrastructureEvent
from resolver.domain.contracts.network_intelligence import (
    CrossDeviceCascadeResult,
    DependencySurfaceStatus,
    DriftPropertyAdvisory,
    DriftRecurrenceResult,
    HiddenProblemSurface,
    HistoricalWanIncidentsResult,
    NetworkDependencyRcaResult,
    TopologyComposeResult,
    WanPathLossResult,
    WanPolicyAdvisory,
)


class NetworkEventStorePort(Protocol):
    """Append/project network.* / drift.* / wan.* events via Phase 2 store — no second bus."""

    def append(self, event: Mapping[str, Any]) -> Mapping[str, Any]: ...

    def iter_since(
        self,
        *,
        sequence: int = 0,
        batch_size: int = 500,
        up_to: int | None = None,
    ) -> Any: ...

    def list_since(self, *, sequence: int = 0, limit: int = 100) -> Sequence[InfrastructureEvent]: ...


class TwinCascadeGraphPort(Protocol):
    """Minimal twin graph contract for network path-loss / cascade / RCA.

    Structural Protocol — satisfied by Phase 3 TwinDependencyGraph wrappers or
    hermetic fixtures without importing twin packages into application code.
    """

    def resolve_asset(self, token: str) -> str | None:
        """Map wan path / adapter / name / asset id → asset id, or None."""

    def has_node(self, asset_id: str) -> bool: ...

    def descendants(self, root: str) -> set[str]: ...

    def ancestors(self, leaf: str) -> set[str]: ...

    def cascading_depth(self, root: str) -> int: ...

    def node_ids(self) -> set[str]: ...


class TwinNetworkContextPort(Protocol):
    """Optional Phase 3 twin context — evidence-based; never mutates network."""

    def path_loss_context(
        self, *, wan_path: str, now: float | None = None
    ) -> WanPathLossResult: ...

    def cascade_wan_context(
        self, *, origin: str, now: float | None = None
    ) -> CrossDeviceCascadeResult: ...

    def network_dependency_rca(
        self,
        *,
        incident_id: str,
        symptom_asset_ids: Sequence[str],
        unhealthy_asset_ids: Sequence[str] | None = None,
        now: float | None = None,
    ) -> NetworkDependencyRcaResult: ...

    def surface_status(self, *, now: float | None = None) -> tuple[DependencySurfaceStatus, ...]: ...


class NetworkMemoryFactsPort(Protocol):
    """Minimal memory facts for WAN history / drift recurrence (Phase 4 shaped)."""

    def list_incidents_by_fingerprint(
        self, fingerprint: str, *, limit: int = 20
    ) -> Sequence[Mapping[str, Any]]: ...

    def list_correlations(
        self, key: str, *, limit: int = 50
    ) -> Sequence[Mapping[str, Any]]: ...

    def list_rca(
        self, incident_id: str, *, limit: int = 20
    ) -> Sequence[Mapping[str, Any]]: ...

    def list_drift_occurrences(
        self, *, device: str, property_id: str, limit: int = 50
    ) -> Sequence[Mapping[str, Any]]: ...


class MemoryNetworkRetrievePort(Protocol):
    """Optional Phase 4 memory retrieve — evidence-gated; never fabricates."""

    def drift_recurrence(
        self, *, device: str, property_id: str, now: float | None = None
    ) -> DriftRecurrenceResult: ...

    def wan_incident_history(
        self, *, fingerprint: str, now: float | None = None
    ) -> HistoricalWanIncidentsResult: ...

    def surface_status(self, *, now: float | None = None) -> tuple[DependencySurfaceStatus, ...]: ...


class MultiWanMutatePort(Protocol):
    """Test/dev probe — production must never call; hermetic tests assert zero invokes."""

    def mutate_v10(self, **kwargs: Any) -> Mapping[str, Any]: ...


class FullConfigRestorePort(Protocol):
    """Test/dev probe — JI-07 must never invoke full-config restore/overwrite."""

    def restore_full_config(self, **kwargs: Any) -> Mapping[str, Any]: ...


class NetworkCollectorPort(Protocol):
    """Read-only collector observations — live adapters only in tests/dev inject paths."""

    def collect(self, *, target: str) -> Mapping[str, Any]: ...


class NetworkIntelligencePort(Protocol):
    """Aggregate Phase 5 advisory surface."""

    def compose_topology(
        self,
        *,
        sites: Sequence[str],
        observations: Sequence[Mapping[str, Any]] | None,
        now: float | None = None,
    ) -> TopologyComposeResult: ...

    def wan_brief(
        self,
        *,
        probes: Any = None,
        enrollment: list | None = None,
        multiwan_snapshot: dict | None = None,
        now: float | None = None,
    ) -> WanPolicyAdvisory: ...

    def drift_advisories(
        self,
        *,
        enrollment: Sequence[Mapping[str, Any]],
        observed: Mapping[str, Any],
        approved: Mapping[str, Any],
        now: float | None = None,
    ) -> tuple[DriftPropertyAdvisory, ...]: ...

    def hidden_problems(
        self,
        *,
        grafana_available: bool | None,
        collector_available: bool | None,
        snapshot: Mapping[str, Any] | None = None,
        now: float | None = None,
    ) -> HiddenProblemSurface: ...
