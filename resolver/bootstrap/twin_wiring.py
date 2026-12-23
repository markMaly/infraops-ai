"""Bootstrap wiring for Digital Twin — may import infrastructure."""
from __future__ import annotations

import json
import os
from typing import Any, Mapping, Sequence

from resolver.application.orchestration.twin_composition import compose_digital_twin_platform
from resolver.application.use_cases.digital_twin_platform import DigitalTwinPlatform
from resolver.infrastructure.persistence.memory_store import SqliteMemoryStore
from resolver.infrastructure.twin.adapter_probes import FleetAdapterProbe
from resolver.infrastructure.twin.discovery_bridge import DiscoveryBridge
from resolver.infrastructure.twin.event_projection import EventStoreTwinSource
from resolver.infrastructure.twin.persistence import SqliteTwinStateStore
from resolver.infrastructure.twin.topology_bridge import TopologyBridge


def _json_env(name: str, default: Any) -> Any:
    raw = os.environ.get(name)
    if raw is None or raw == "":
        return default
    try:
        return json.loads(raw)
    except (TypeError, ValueError):
        return default


def build_digital_twin_platform(
    *,
    database: str | None = None,
    memory_database: str | None = None,
    event_store: Any | None = None,
    enrolled_dependencies: Mapping[str, Sequence[str]] | None = None,
    critical_devices: Sequence[str] | None = None,
    collector=None,
) -> DigitalTwinPlatform:
    deps = enrolled_dependencies
    if deps is None:
        parsed = _json_env("INFRAOPS_DEPENDENCIES", {})
        deps = parsed if isinstance(parsed, dict) else {}
    critical = critical_devices
    if critical is None:
        parsed_c = _json_env("INFRAOPS_CRITICAL_DEVICES", [])
        critical = parsed_c if isinstance(parsed_c, list) else []

    # Keep Memory opt-in and separate from the topology database.
    memory_path = memory_database if memory_database is not None else os.getenv("INFRAOPS_TWIN_MEMORY_DB")
    return compose_digital_twin_platform(
        memory_store=SqliteMemoryStore(memory_path) if memory_path else None,
        discovery=DiscoveryBridge(database=database),
        probes=FleetAdapterProbe(database=database, collector=collector),
        events=EventStoreTwinSource(event_store) if event_store is not None else None,
        topology=TopologyBridge(database=database),
        store=SqliteTwinStateStore(database) if database else None,
        enrolled_dependencies=deps,
        critical_devices=critical,
    )
