"""Attach the existing SQLite Event Bus to recovery lifecycle publication."""
from resolver.application.use_cases.recovery_lifecycle import (
    bind_recovery_event_bus,
    recovery_event_bus,
    register_recovery_lifecycle_consumer,
)


def attach_recovery_event_bus(database, bus=None):
    current = recovery_event_bus(database)
    if current is not None:
        return current
    if bus is None:
        factory = globals().get("SqliteEventBus")
        policy = globals().get("BusPolicyContext")
        if factory is None or policy is None:
            try:
                from resolver.domain.contracts.bus_policy import BusPolicyContext as policy
                from resolver.infrastructure.persistence.sqlite_event_bus import SqliteEventBus as factory
            except Exception:
                return None
        if factory is None or policy is None:
            return None
        bus = factory(
            database,
            auto_recover_on_start=True,
            policy_context=policy.fail_closed_default(),
            worker_id="recovery-lifecycle",
        )
    bind_recovery_event_bus(database, bus)
    register_recovery_lifecycle_consumer(database, bus)
    return bus
