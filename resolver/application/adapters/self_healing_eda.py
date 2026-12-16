"""EDA adapters for Phase 6 — reuse sole EventStore / EventBus (no competing bus)."""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from resolver.domain.contracts.events import InfrastructureEvent


class EventStoreHealOutbox:
    """Append heal events to durable EventStore (and optional bus publish)."""

    def __init__(self, *, event_store: Any, event_bus: Any | None = None):
        self._store = event_store
        self._bus = event_bus
        self._events: list[InfrastructureEvent] = []

    def append(self, event: InfrastructureEvent) -> None:
        payload = dict(event)
        # Safety clamps at the EDA boundary.
        payload["authority"] = "none"
        body = payload.get("payload")
        if isinstance(body, Mapping):
            clean = dict(body)
            clean["physical_writes"] = False
            clean["execution_authorized"] = False
            clean["admission_auto_granted"] = False
            clean["fabricated"] = False
            payload["payload"] = clean
        appended = self._store.append(payload)
        published: Mapping[str, Any] | None = None
        if self._bus is not None:
            published = self._bus.publish(payload)
        record = dict(payload)
        record["_append"] = appended
        if published is not None:
            record["_publish"] = published
        self._events.append(record)  # type: ignore[arg-type]

    def list_events(self) -> Sequence[InfrastructureEvent]:
        return tuple(self._events)
