"""Application ports for Digital Twin — dependency inversion."""
from __future__ import annotations

from typing import Any, Iterator, Mapping, Protocol, Sequence


class TwinDiscoveryPort(Protocol):
    """Read-only discovery — never enrolls or mutates."""

    def discover(self, *, now: float | None = None) -> Sequence[Mapping[str, Any]]:
        ...


class TwinAdapterProbePort(Protocol):
    """Read-only adapter health probes for the enrolled fleet."""

    def probe_all(self, *, now: float | None = None) -> Sequence[Mapping[str, Any]]:
        ...

    def probe(self, adapter_id: str, *, now: float | None = None) -> Mapping[str, Any]:
        ...


class TwinEventSourcePort(Protocol):
    """Paged event iteration for twin rebuild (iter_since semantics)."""

    def iter_since(
        self, sequence: int = 0, *, batch_size: int = 500
    ) -> Iterator[Mapping[str, Any]]:
        ...

    def high_water(self) -> int:
        ...


class TwinTopologyPort(Protocol):
    """Observed physical/logical topology edges from existing collectors."""

    def snapshot(self, *, now: float | None = None) -> Mapping[str, Any]:
        ...


class TwinStateStorePort(Protocol):
    """Durable twin historical states — advisory snapshots only."""

    def save_snapshot(self, payload: Mapping[str, Any], *, observed_at: float) -> None:
        ...

    def history(self, *, limit: int = 50) -> Sequence[Mapping[str, Any]]:
        ...

    def at(self, observed_at: float, *, max_age: float = 3600.0) -> Mapping[str, Any] | None:
        ...
