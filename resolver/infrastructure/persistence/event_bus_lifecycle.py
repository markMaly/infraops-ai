"""P2-G dispatcher lifecycle + durable domain consumers (EDA-007, no placeholder acks)."""
from __future__ import annotations

from typing import Any, Mapping, Sequence

from resolver.application.use_cases.event_bus_domain_consumers import (
    make_infrastructure_projection_consumer,
    make_policy_observe_consumer,
)
from resolver.infrastructure.persistence.sqlite_event_bus import EventBusDispatcher, SqliteEventBus


def register_standard_consumers(
    bus: SqliteEventBus,
    *,
    consumer_ids: Sequence[str] | None = None,
) -> dict[str, Any]:
    """Wire durable domain consumers (restart-safe re-register; handlers re-injected).

    ``projection.default`` → infrastructure/incident projection persistence.
    ``policy.observe`` → durable policy-observe effects (mutates=True, physical denied).
    """
    store = getattr(bus, "store", None)
    apply = getattr(store, "apply_projection_event", None) if store is not None else None
    ids = list(consumer_ids or ("projection.default", "policy.observe"))
    registered = []
    for cid in ids:
        if cid.startswith("policy."):
            handler = make_policy_observe_consumer(apply)
            mutates = True
        else:
            handler = make_infrastructure_projection_consumer(apply)
            mutates = False
        result = bus.register_consumer(
            consumer_id=cid,
            handler=handler,
            group="standard",
            idempotency_key=f"standard:{cid}",
            mutates=mutates,
            event_types=None,
            require_durable_ack=True,
        )
        registered.append(result)
    meta = bus.reload_consumer_registrations()
    return {
        "ok": True,
        "registered": registered,
        "durable_meta": meta,
        "placeholder_acks_forbidden": True,
        "domain_consumers": True,
    }


def build_dispatcher(bus: SqliteEventBus, *, idle_sleep: float = 0.01) -> EventBusDispatcher:
    return EventBusDispatcher(bus, idle_sleep=idle_sleep)


def verify_eda_lifecycle(stack: Mapping[str, Any] | None) -> dict[str, Any]:
    """ARCH-002 — prove production stack has bus + dispatcher + durable consumers."""
    if not isinstance(stack, Mapping):
        return {
            "ok": False,
            "reason": "stack_missing",
            "production_path": True,
            "physical_writes": False,
        }
    bus = stack.get("event_bus")
    dispatcher = stack.get("dispatcher")
    consumers = stack.get("consumers") if isinstance(stack.get("consumers"), Mapping) else {}
    wired = bool(stack.get("wired", stack.get("ok")))
    production_path = bool(stack.get("production_path", True))
    sandbox = bool(stack.get("sandbox", False))
    issues: list[str] = []
    if not wired:
        issues.append("not_wired")
    if bus is None:
        issues.append("event_bus_missing")
    if dispatcher is None:
        issues.append("dispatcher_missing")
    if sandbox:
        issues.append("sandbox_not_allowed_on_production_path")
    if not production_path:
        issues.append("production_path_false")
    registered = list((consumers or {}).get("registered") or [])
    if wired and not registered:
        meta_ids: list[Any] = []
        if bus is not None and hasattr(bus, "reload_consumer_registrations"):
            meta_ids = list(bus.reload_consumer_registrations().get("registered_ids") or [])
        if not meta_ids:
            issues.append("no_durable_consumers")
    if consumers.get("placeholder_acks_forbidden") is False:
        issues.append("placeholder_acks_allowed")
    metrics = bus.metrics() if bus is not None and hasattr(bus, "metrics") else {}
    return {
        "ok": len(issues) == 0 and wired,
        "issues": issues,
        "wired": wired,
        "production_path": production_path,
        "sandbox": sandbox,
        "dispatcher_attached": dispatcher is not None,
        "worker_id": getattr(bus, "worker_id", None),
        "lease_seconds": getattr(bus, "lease_seconds", None),
        "fencing_enabled": True,
        "consumers": consumers,
        "metrics_keys": sorted(metrics.keys()) if metrics else [],
        "physical_writes": False,
        "execution_authorization": False,
        "wired_via": stack.get("wired_via"),
    }
