"""Bootstrap wiring for JARVIS 3.0 Phase 2 ports (composition + infra adapters)."""
from __future__ import annotations

from pathlib import Path
from typing import Any

from resolver.application.orchestration.composition import RuntimePorts, build_runtime_ports
from resolver.infrastructure.persistence.event_store import SqliteEventStore


def event_store_factory(database: str | Path) -> SqliteEventStore:
    return SqliteEventStore(database)


def wire_phase2_runtime_ports() -> RuntimePorts:
    """Composition root + infrastructure injection. Physical writes remain denied."""
    return build_runtime_ports(event_store_factory=event_store_factory)
