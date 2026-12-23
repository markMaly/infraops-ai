"""Application ports for Phase 5 Network Intelligence.

INT-002: Twin and Memory ports return evidence-based results when contracts are
satisfied; honest unavailable when missing. Never fabricate forecasts or mutate.

Twin graph shape matches Phase 3 ``TwinDependencyGraph`` (``nodes``, ``forward``,
``descendants``, ``ancestors``). Memory facts match Phase 4 ``SqliteMemoryStore``
(``list_by_fingerprint``, ``list_correlations``, ``list_rca``).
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


class TwinDependencyGraphPort(Protocol):
    """Phase 3 TwinDependencyGraph surface — no extra methods required on the graph.

    Alias resolution lives on the registry / wrapper, not on the graph object.
    """

    nodes: set[str]
    forward: Mapping[str, set[str]]

    def descendants(self, root: str) -> set[str]: ...

    def ancestors(self, leaf: str) -> set[str]: ...


class TwinAssetRegistryPort(Protocol):
    """Optional Phase 3 UnifiedAssetRegistry alias lookup."""

    def get(self, asset_id: str) -> Any: ...

    def get_by_name(self, name: str) -> Any: ...

    def get_by_adapter(self, adapter_id: str) -> Any: ...


class TwinCascadeGraphPort(Protocol):
    """Network-facing twin view: graph queries plus alias resolution."""

    def resolve_asset(self, token: str) -> str | None:
        """Map wan path / adapter / name / asset id → asset id, or None."""

    def has_node(self, asset_id: str) -> bool: ...

    def descendants(self, root: str) -> set[str]: ...

    def ancestors(self, leaf: str) -> set[str]: ...

    def cascading_depth(self, root: str) -> int: ...

    def node_ids(self) -> set[str]: ...

    def has_cycle(self) -> bool: ...

    def edge_count(self) -> int: ...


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
    """Phase 4 SqliteMemoryStore facts for WAN history / drift recurrence.

    Drift recurrence is derived from fingerprints + correlations — the store has
    no ``list_drift_occurrences`` API. Rows may be mappings or typed records.
    """

    def list_by_fingerprint(
        self, fingerprint: str, *, limit: int = 20
    ) -> Sequence[Any]: ...

    def list_correlations(
        self, key: str, *, limit: int = 50
    ) -> Sequence[Any]: ...

    def list_rca(
        self, incident_id: str, *, limit: int = 20
    ) -> Sequence[Any]: ...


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
    """Read-only collector observations — live adapters only in tests/dev inject paths.

    Admission uses independent inventory from ``list_observed``. ``collect`` alone
    must not attest a caller-named identity.
    """

    def collect(self, *, target: str) -> Mapping[str, Any]: ...

    def list_observed(self) -> Sequence[Mapping[str, Any]]: ...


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

    def path_loss_context(
        self, *, wan_path: str, now: float | None = None
    ) -> WanPathLossResult: ...
