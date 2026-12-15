"""Bootstrap wiring for JARVIS 3.0 Phase 2 ports (composition + infra adapters).

Production path (package-native): ``bootstrap_production_event_bus`` +
``production_runtime_event_bus_tick`` call ``wire_event_bus_stack`` and the
flatten-safe application tick. Physical writes remain denied.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Mapping

from resolver.application.orchestration.composition import RuntimePorts, build_runtime_ports
from resolver.application.orchestration.event_bus_runtime import run_event_bus_tick
from resolver.infrastructure.persistence.event_bus_lifecycle import (
    build_dispatcher,
    register_standard_consumers,
    verify_eda_lifecycle,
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
        "sandbox": False,
        "production_path": True,
        "wired_via": "wire_event_bus_stack",
    }


def wire_phase2_runtime_ports() -> RuntimePorts:
    """Composition root + infrastructure injection. Physical writes remain denied."""
    return build_runtime_ports(
        event_store_factory=event_store_factory,
        event_bus_factory=event_bus_factory,
    )


def resolve_event_bus_database(environ: Mapping[str, str] | None = None) -> Path | None:
    """Resolve durable EDA DB path from env (fail closed when unset)."""
    env = environ if environ is not None else os.environ
    for key in (
        "INFRAOPS_EVENT_BUS_DB",
        "INFRAOPS_DB",
        "INFRAOPS_OPERATOR_CONFIG_DB",
    ):
        raw = (env.get(key) or "").strip()
        if raw:
            return Path(raw)
    return None


def bootstrap_production_event_bus(
    *,
    database: str | Path | None = None,
    environ: Mapping[str, str] | None = None,
    worker_id: str | None = None,
    start_dispatcher: bool | None = None,
) -> dict[str, Any]:
    """Wire SqliteEventBus + standard consumers + dispatcher for production runtime.

    Used by package-native bootstrap (``bootstrap_application`` / ``agent_main``).
    Never authorizes physical writes. Dispatcher auto-start is opt-in via
    ``start_dispatcher`` or ``INFRAOPS_EVENT_BUS_DISPATCHER=1``.
    """
    env = dict(environ) if environ is not None else dict(os.environ)
    db = Path(database) if database is not None else resolve_event_bus_database(env)
    if db is None:
        return {
            "ok": False,
            "wired": False,
            "reason": "event_bus_database_unconfigured",
            "physical_writes": False,
            "execution_authorization": False,
            "sandbox": False,
            "production_path": True,
            "authorize_mutation": False,
        }
    if (env.get("INFRAOPS_ALLOW_PHYSICAL_WRITES") or "").strip() in ("1", "true", "TRUE"):
        return {
            "ok": False,
            "wired": False,
            "reason": "physical_writes_forbidden_on_event_bus_bootstrap",
            "physical_writes": False,
            "execution_authorization": False,
            "sandbox": False,
            "production_path": True,
            "authorize_mutation": False,
        }
    stack = wire_event_bus_stack(db, worker_id=worker_id or env.get("INFRAOPS_EVENT_BUS_WORKER_ID"))
    auto = start_dispatcher
    if auto is None:
        auto = (env.get("INFRAOPS_EVENT_BUS_DISPATCHER") or "").strip().lower() in (
            "1",
            "true",
            "yes",
        )
    dispatcher_started = None
    if auto:
        dispatcher_started = stack["dispatcher"].start()
    wired = {
        **stack,
        "ok": True,
        "wired": True,
        "database": str(db),
        "dispatcher_started": dispatcher_started,
        "sandbox": False,
        "production_path": True,
        "authorize_mutation": False,
        "runtime_ports": wire_phase2_runtime_ports(),
    }
    # ARCH-002: attach lifecycle verification on the production bootstrap path.
    wired["lifecycle"] = verify_eda_lifecycle(wired)
    return wired


def production_runtime_event_bus_tick(
    stack: Mapping[str, Any] | None,
    *,
    discovery_observations: list | None = None,
    evidence_packs: dict[str, Any] | list | None = None,
    recovery_outcomes: list | None = None,
    now: float | None = None,
    drain: bool = True,
    publish: bool = True,
) -> dict[str, Any]:
    """Production bootstrap/runtime tick using a wired ``wire_event_bus_stack`` result."""
    if not isinstance(stack, Mapping) or not stack.get("wired", stack.get("ok")):
        return {
            "ok": False,
            "production_path": True,
            "sandbox": False,
            "reason": "event_bus_not_wired",
            "bus": False,
            "physical_writes": False,
            "execution_authorization": False,
            "authorize_mutation": False,
        }
    tick = run_event_bus_tick(
        event_bus=stack.get("event_bus"),
        event_store=stack.get("event_store"),
        dispatcher=stack.get("dispatcher"),
        discovery_observations=discovery_observations,
        evidence_packs=evidence_packs,
        recovery_outcomes=recovery_outcomes,
        now=now,
        drain=drain,
        publish=publish,
    )
    return {
        **tick,
        "wired_via": stack.get("wired_via") or "wire_event_bus_stack",
        "database": stack.get("database"),
    }
