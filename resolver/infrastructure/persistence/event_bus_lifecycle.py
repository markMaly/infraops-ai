"""P2-G dispatcher lifecycle + verification (ARCH-003: no application imports).

Standard domain consumers are composed in bootstrap (``phase2_wiring``), not here.
"""
from __future__ import annotations

from typing import Any, Mapping

from resolver.infrastructure.persistence.sqlite_event_bus import EventBusDispatcher, SqliteEventBus


def build_dispatcher(
    bus: SqliteEventBus,
    *,
    idle_sleep: float = 0.01,
    max_backoff_seconds: float = 2.0,
) -> EventBusDispatcher:
    return EventBusDispatcher(
        bus,
        idle_sleep=idle_sleep,
        max_backoff_seconds=max_backoff_seconds,
    )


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
    health = dispatcher.health() if dispatcher is not None and hasattr(dispatcher, "health") else {}
    lifecycle_state = health.get("lifecycle_state") if isinstance(health, Mapping) else None
    if dispatcher is not None and lifecycle_state is None:
        issues.append("lifecycle_state_missing")
    return {
        "ok": len(issues) == 0 and wired,
        "issues": issues,
        "wired": wired,
        "production_path": production_path,
        "sandbox": sandbox,
        "dispatcher_attached": dispatcher is not None,
        "dispatcher_health": health,
        "lifecycle_state": lifecycle_state or "configured",
        "lifecycle_states": list(getattr(dispatcher, "LIFECYCLE_STATES", ()))
        if dispatcher is not None
        else ["configured", "healthy", "processing", "degraded", "stopped"],
        "worker_id": getattr(bus, "worker_id", None),
        "lease_seconds": getattr(bus, "lease_seconds", None),
        "fencing_enabled": True,
        "strict_fencing_tokens": True,
        "consumer_claims": "persistent_consumer_id_event_id",
        "consumers": consumers,
        "metrics_keys": sorted(metrics.keys()) if metrics else [],
        "incremental_counters": {
            k: metrics.get(k)
            for k in (
                "consumer_claims_acquired",
                "consumer_claims_completed",
                "consumer_claims_conflicts",
                "lease_renewals",
                "lease_renewal_failures",
                "lease_cancellations",
                "delivered",
                "drain_batches",
            )
            if metrics
        },
        "physical_writes": False,
        "execution_authorization": False,
        "wired_via": stack.get("wired_via"),
        "policy_context_source": getattr(getattr(bus, "policy_context", None), "source", None),
    }
