"""Application ports for Phase 5 Network Intelligence.

Twin and memory ports are frozen contracts that return DEPENDENCY_BLOCKED
until Phase 3 / Phase 4 exit PASS. Implementations must not invent results.
"""
from __future__ import annotations

from typing import Any, Mapping, Protocol, Sequence

from resolver.domain.contracts.events import InfrastructureEvent
from resolver.domain.contracts.network_intelligence import (
    DependencySurfaceStatus,
    DriftPropertyAdvisory,
    HiddenProblemSurface,
    TopologyComposeResult,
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


class TwinNetworkContextPort(Protocol):
    """Optional Phase 3 twin context for path-loss / cascade — blocked until twin PASS."""

    def path_loss_context(
        self, *, wan_path: str, now: float | None = None
    ) -> DependencySurfaceStatus: ...

    def cascade_wan_context(
        self, *, origin: str, now: float | None = None
    ) -> DependencySurfaceStatus: ...


class MemoryNetworkRetrievePort(Protocol):
    """Optional Phase 4 memory retrieve for drift/WAN recurrence — blocked until memory PASS."""

    def drift_recurrence(
        self, *, device: str, property_id: str, now: float | None = None
    ) -> DependencySurfaceStatus: ...

    def wan_incident_history(
        self, *, fingerprint: str, now: float | None = None
    ) -> DependencySurfaceStatus: ...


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
