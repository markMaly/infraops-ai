"""Bootstrap wiring for JARVIS 3.0 Phase 2 ports (composition + infra adapters).

Production path (package-native): ``bootstrap_production_event_bus`` +
``production_runtime_event_bus_tick`` call ``wire_event_bus_stack`` and the
flatten-safe application tick. Physical writes remain denied.

ARCH-003: domain consumers are composed here (bootstrap), not in infrastructure.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Mapping, Sequence

from resolver.application.orchestration.composition import RuntimePorts, build_runtime_ports
from resolver.architecture.ai_providers import resolve_provider_config
from resolver.infrastructure.transports.provider_http import HttpProviderTransport, ProviderTransportConfig, ProviderTransportError
from resolver.application.orchestration.event_bus_runtime import run_event_bus_tick
from resolver.application.use_cases.event_bus_domain_consumers import (
    make_execution_projection_consumer,
    make_infrastructure_projection_consumer,
    make_policy_observe_consumer,
)
from resolver.domain.contracts.bus_policy import BusPolicyContext
from resolver.application.use_cases.disaster_recovery import DisasterRecoveryService
from resolver.infrastructure.persistence.disaster_recovery_store import (
    SqliteDisasterRecoveryStore,
)
from resolver.infrastructure.persistence.event_bus_lifecycle import (
    build_dispatcher,
    verify_eda_lifecycle,
)
from resolver.infrastructure.persistence.event_store import SqliteEventStore
from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus


def event_store_factory(database: str | Path) -> SqliteEventStore:
    return SqliteEventStore(database)


def disaster_recovery_store_factory(database: str | Path) -> SqliteDisasterRecoveryStore:
    """DR transactional outbox store on the same durable DB as the sole EDA bus."""
    store = SqliteDisasterRecoveryStore(database)
    store.ensure_schema()
    return store


def drain_disaster_recovery_outbox(
    *,
    disaster_recovery_store: SqliteDisasterRecoveryStore,
    event_bus: SqliteEventBus,
    max_batch: int = 100,
) -> dict[str, Any]:
    """Drain the DR outbox onto the existing ADR-005 EventBusPort. Not a second bus."""
    service = DisasterRecoveryService(disaster_recovery_store, event_bus=event_bus)
    result = dict(service.publish_pending_to_bus(max_batch=max_batch))
    result["second_bus"] = False
    result["event_bus_composition"] = "WIRED"
    result["physical_writes"] = False
    return result


def event_bus_factory(
    database: str | Path,
    *,
    event_store: SqliteEventStore | None = None,
    worker_id: str | None = None,
    lease_seconds: float = 30.0,
    policy_context: BusPolicyContext | None = None,
) -> SqliteEventBus:
    store = event_store or SqliteEventStore(database)
    return SqliteEventBus(
        database,
        event_store=store,
        worker_id=worker_id,
        lease_seconds=lease_seconds,
        auto_recover_on_start=True,
        policy_context=policy_context or BusPolicyContext.fail_closed_default(),
    )


def register_standard_consumers(
    bus: SqliteEventBus,
    *,
    consumer_ids: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Compose durable domain consumers at bootstrap (ARCH-003 / EDA-007 / EDA-012)."""
    store = getattr(bus, "store", None)
    apply = getattr(store, "apply_projection_event", None) if store is not None else None
    ids = list(
        consumer_ids
        or ("projection.default", "policy.observe", "execution.project")
    )
    registered = []
    for cid in ids:
        # Standard consumers persist projections only (observational).
        # Simulation / authorized_execution kinds require explicit registration + trusted context.
        if cid.startswith("policy."):
            handler = make_policy_observe_consumer(apply)
            allowed = ("policy",)
        elif cid.startswith("execution."):
            handler = make_execution_projection_consumer(apply)
            allowed = ("execution",)
        else:
            handler = make_infrastructure_projection_consumer(apply)
            allowed = ("infrastructure", "incident")
        result = bus.register_consumer(
            consumer_id=cid,
            handler=handler,
            group="standard",
            idempotency_key=f"standard:{cid}",
            mutates=False,
            event_types=None,
            require_durable_ack=True,
            kind="observational",
            allowed_projections=allowed,
        )
        registered.append(result)
    meta = bus.reload_consumer_registrations()
    return {
        "ok": True,
        "registered": registered,
        "durable_meta": meta,
        "placeholder_acks_forbidden": True,
        "domain_consumers": True,
        "composed_via": "bootstrap.phase2_wiring",
    }


def wire_event_bus_stack(
    database: str | Path,
    *,
    worker_id: str | None = None,
    register_consumers: bool = True,
    policy_context: BusPolicyContext | None = None,
    environ: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Produce store+bus+optional standard consumers + dispatcher (no physical writes)."""
    ctx = policy_context
    if ctx is None and environ is not None:
        ctx = BusPolicyContext.from_environ(environ)
    if ctx is None:
        ctx = BusPolicyContext.fail_closed_default()
    store = event_store_factory(database)
    bus = event_bus_factory(
        database,
        event_store=store,
        worker_id=worker_id,
        policy_context=ctx,
    )
    consumers = (
        register_standard_consumers(bus)
        if register_consumers
        else {"ok": True, "registered": [], "placeholder_acks_forbidden": True}
    )
    dispatcher = build_dispatcher(bus)
    dr_store = disaster_recovery_store_factory(database)
    return {
        "ok": True,
        "event_store": store,
        "event_bus": bus,
        "dispatcher": dispatcher,
        "consumers": consumers,
        "disaster_recovery_store": dr_store,
        "policy_context": ctx.as_dict(),
        "physical_writes": False,
        "execution_authorization": False,
        "sandbox": False,
        "production_path": True,
        "wired_via": "wire_event_bus_stack",
        "event_bus_composition": "WIRED",
    }


def wire_phase2_runtime_ports() -> RuntimePorts:
    """Composition root + infrastructure injection. Physical writes remain denied."""
    return build_runtime_ports(
        event_store_factory=event_store_factory,
        event_bus_factory=event_bus_factory,
        disaster_recovery_store_factory=disaster_recovery_store_factory,
        provider_config=resolve_provider_config,
        provider_transport=HttpProviderTransport,
        provider_transport_config=ProviderTransportConfig,
        provider_transport_error=ProviderTransportError,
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
    policy_context: BusPolicyContext | None = None,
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
    ctx = policy_context or BusPolicyContext.from_environ(env)
    stack = wire_event_bus_stack(
        db,
        worker_id=worker_id or env.get("INFRAOPS_EVENT_BUS_WORKER_ID"),
        policy_context=ctx,
        environ=env,
    )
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
    dr_drain = None
    dr_store = stack.get("disaster_recovery_store")
    event_bus = stack.get("event_bus")
    if drain and dr_store is not None and event_bus is not None:
        dr_drain = drain_disaster_recovery_outbox(
            disaster_recovery_store=dr_store,
            event_bus=event_bus,
        )
    return {
        **tick,
        "wired_via": stack.get("wired_via") or "wire_event_bus_stack",
        "database": stack.get("database"),
        "dr_outbox_drain": dr_drain,
        "event_bus_composition": "WIRED",
        "second_bus": False,
    }
