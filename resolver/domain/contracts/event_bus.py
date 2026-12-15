"""P2-G event bus port — domain-facing, no broker/SQLite/HTTP imports.

In-process durable dispatch is an infrastructure concern. This port defines
publish/subscribe, outbox drain, checkpoints, DLQ, and consumer registration.
Replay and mutate-intent consumers must never bypass policy or authorize
physical writes.
"""
from __future__ import annotations

from typing import Any, Callable, Mapping, Protocol, Sequence

from resolver.domain.contracts.events import InfrastructureEvent

ConsumerHandler = Callable[[InfrastructureEvent], Mapping[str, Any] | None]


class EventBusPort(Protocol):
    """Durable in-process event bus with outbox, checkpoints, and DLQ."""

    def publish(self, event: Mapping[str, Any]) -> dict[str, Any]:
        """Persist (optional) and enqueue for durable dispatch. Never upgrades authority."""

    def subscribe(
        self,
        *,
        consumer_id: str,
        handler: ConsumerHandler,
        event_types: Sequence[str] | None = None,
        group: str | None = None,
        idempotency_key: str | None = None,
        mutates: bool = False,
    ) -> dict[str, Any]:
        """Register a consumer. ``mutates=True`` requires evaluate_and_enforce on dispatch."""

    def register_consumer(
        self,
        *,
        consumer_id: str,
        handler: ConsumerHandler,
        event_types: Sequence[str] | None = None,
        group: str | None = None,
        idempotency_key: str | None = None,
        mutates: bool = False,
    ) -> dict[str, Any]:
        """Alias for subscribe with explicit idempotency key for registration."""

    def drain_outbox(self, *, max_batch: int = 100) -> dict[str, Any]:
        """Durable dispatch: deliver pending outbox rows at-least-once."""

    def checkpoint(self, *, consumer_id: str, group: str | None = None) -> dict[str, Any]:
        """Return the durable checkpoint for a consumer/group."""

    def set_checkpoint(
        self,
        *,
        consumer_id: str,
        sequence: int,
        group: str | None = None,
    ) -> dict[str, Any]:
        """Advance the durable checkpoint (monotonic)."""

    def dead_letters(self, *, limit: int = 100) -> Sequence[Mapping[str, Any]]:
        """List DLQ entries."""

    def replay(
        self,
        *,
        sequence: int = 0,
        up_to: int | None = None,
        consumer_ids: Sequence[str] | None = None,
    ) -> dict[str, Any]:
        """Full store replay for simulated recovery only.

        Never invokes physical write adapters. Always gates mutate consumers with
        ``evaluate_and_enforce(..., physical_writes_requested=False)``.
        """

    def request_shutdown(self) -> None:
        """Graceful shutdown: stop accepting new drain work."""

    def retain_below_checkpoint(self, *, floor_sequence: int = 0) -> dict[str, Any]:
        """Delete/archive outbox (and optional store) rows below the min checkpoint."""

    def metrics(self) -> dict[str, Any]:
        """Basic observability counters / trace dict."""
