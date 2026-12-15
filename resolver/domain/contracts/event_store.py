"""P2-C/P2-G durable event store port — domain-facing, no SQLite/HTTP imports."""
from __future__ import annotations

from typing import Any, Iterator, Literal, Mapping, Protocol, Sequence

from resolver.domain.contracts.events import InfrastructureEvent

ProjectionName = Literal[
    "infrastructure",
    "incident",
    "policy",
    "execution",
]


class EventStorePort(Protocol):
    """Persistent append-only event log with idempotency and rebuild."""

    def append(self, event: Mapping[str, Any]) -> dict[str, Any]:
        """Append one event. Duplicate idempotency_key → duplicate detected, no double-write."""

    def get(self, event_id: str) -> InfrastructureEvent | None: ...

    def list_since(
        self, *, sequence: int = 0, limit: int = 100
    ) -> Sequence[InfrastructureEvent]: ...

    def iter_since(
        self,
        *,
        sequence: int = 0,
        batch_size: int = 500,
        up_to: int | None = None,
    ) -> Iterator[InfrastructureEvent]:
        """Stream events after ``sequence`` in pages until exhausted (no silent clamp loss)."""

    def rebuild_projection(self, name: ProjectionName) -> dict[str, Any]:
        """Rebuild a named projection from the durable log (crash-safe, full stream)."""

    def projection_snapshot(self, name: ProjectionName) -> dict[str, Any]: ...

    def detect_duplicate(self, idempotency_key: str) -> bool: ...
