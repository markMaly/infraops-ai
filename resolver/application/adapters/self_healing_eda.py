"""EDA adapters for Phase 6 — reuse sole EventStore / EventBus (no competing bus)."""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from resolver.domain.contracts.events import InfrastructureEvent


class EventStoreHealOutbox:
    """Append heal events to durable EventStore (and optional bus publish)."""

    def __init__(self, *, event_store: Any, event_bus: Any | None = None):
        self._store = event_store
        self.bus = event_bus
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
        published: Mapping[str, Any] | None = None
        if self.bus is not None:
            if getattr(self.bus, "persist_on_publish", False) is not True:
                raise RuntimeError("atomic_event_publish_required")
            published = self.bus.publish(payload)
            if published.get("ok") is not True or published.get("atomic") is not True:
                raise RuntimeError("heal_event_publish_failed")
            appended = published
        else:
            appended = self._store.append(payload)
        record = dict(payload)
        record["_append"] = appended
        if published is not None:
            record["_publish"] = published
        self._events.append(record)  # type: ignore[arg-type]

    def remember(self, event: InfrastructureEvent) -> None:
        """Record an event that was already appended atomically with a stage write."""
        self._events.append(event)

    def list_events(self) -> Sequence[InfrastructureEvent]:
        return tuple(self._events)
