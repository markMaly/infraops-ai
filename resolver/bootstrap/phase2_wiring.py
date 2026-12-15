"""Bootstrap wiring for JARVIS 3.0 Phase 2 ports (composition + infra adapters)."""
from __future__ import annotations

from pathlib import Path

from resolver.application.orchestration.composition import RuntimePorts, build_runtime_ports
from resolver.infrastructure.persistence.event_store import SqliteEventStore
from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus


def event_store_factory(database: str | Path) -> SqliteEventStore:
    return SqliteEventStore(database)


def event_bus_factory(database: str | Path, *, event_store: SqliteEventStore | None = None) -> SqliteEventBus:
    store = event_store or SqliteEventStore(database)
    return SqliteEventBus(database, event_store=store)


def wire_phase2_runtime_ports() -> RuntimePorts:
    """Composition root + infrastructure injection. Physical writes remain denied."""
    return build_runtime_ports(
        event_store_factory=event_store_factory,
        event_bus_factory=event_bus_factory,
    )
