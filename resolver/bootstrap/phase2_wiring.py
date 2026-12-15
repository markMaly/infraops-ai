"""Bootstrap wiring for JARVIS 3.0 Phase 2 ports (composition + infra adapters)."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from resolver.application.orchestration.composition import RuntimePorts, build_runtime_ports
from resolver.infrastructure.persistence.event_bus_lifecycle import (
    build_dispatcher,
    register_standard_consumers,
)
from resolver.infrastructure.persistence.event_store import SqliteEventStore
from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus


def event_store_factory(database: str | Path) -> SqliteEventStore:
    return SqliteEventStore(database)


def event_bus_factory(
    database: str | Path,
    *,
    event_store: SqliteEventStore | None = None,
    worker_id: str | None = None,
    lease_seconds: float = 30.0,
) -> SqliteEventBus:
    store = event_store or SqliteEventStore(database)
    return SqliteEventBus(
        database,
        event_store=store,
        worker_id=worker_id,
        lease_seconds=lease_seconds,
        auto_recover_on_start=True,
    )


def wire_event_bus_stack(
    database: str | Path,
    *,
    worker_id: str | None = None,
    register_consumers: bool = True,
) -> dict[str, Any]:
    """Produce store+bus+optional standard consumers + dispatcher (no physical writes)."""
    store = event_store_factory(database)
    bus = event_bus_factory(database, event_store=store, worker_id=worker_id)
    consumers = register_standard_consumers(bus) if register_consumers else {"ok": True, "registered": []}
    dispatcher = build_dispatcher(bus)
    return {
        "ok": True,
        "event_store": store,
        "event_bus": bus,
        "dispatcher": dispatcher,
        "consumers": consumers,
        "physical_writes": False,
        "execution_authorization": False,
    }


def wire_phase2_runtime_ports() -> RuntimePorts:
    """Composition root + infrastructure injection. Physical writes remain denied."""
    return build_runtime_ports(
        event_store_factory=event_store_factory,
        event_bus_factory=event_bus_factory,
    )
