"""P2-G dispatcher lifecycle + standard simulated consumers (no physical writes)."""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from resolver.infrastructure.persistence.sqlite_event_bus import EventBusDispatcher, SqliteEventBus


def projection_consumer(event: Mapping[str, Any]) -> dict[str, Any]:
    """Read-only projection consumer — never requests physical writes."""
    return {
        "ok": True,
        "projected": True,
        "event_id": event.get("event_id"),
        "type": event.get("type"),
        "sequence": event.get("sequence"),
        "physical_writes": False,
        "freshness": "store_sequence",
    }


def register_standard_consumers(
    bus: SqliteEventBus,
    *,
    consumer_ids: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Wire hermetic producers' counterpart consumers (restart-safe re-register)."""
    ids = list(consumer_ids or ("projection.default", "policy.observe"))
    registered = []
    for cid in ids:
        mutates = cid.startswith("policy.")
        result = bus.register_consumer(
            consumer_id=cid,
            handler=projection_consumer,
            group="standard",
            idempotency_key=f"standard:{cid}",
            mutates=mutates,
            event_types=None,
        )
        registered.append(result)
    meta = bus.reload_consumer_registrations()
    return {"ok": True, "registered": registered, "durable_meta": meta}


def build_dispatcher(bus: SqliteEventBus, *, idle_sleep: float = 0.01) -> EventBusDispatcher:
    return EventBusDispatcher(bus, idle_sleep=idle_sleep)
