"""Attach the existing SQLite Event Bus to workspace domain publication."""

_BUSES = {}


def workspace_event_bus(database):
    return _BUSES.get(str(database))


def attach_workspace_event_bus(database, bus=None):
    current = workspace_event_bus(database)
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
        bus = factory(
            database,
            auto_recover_on_start=False,
            policy_context=policy.fail_closed_default(),
            worker_id="operations-workspace",
        )
    _BUSES[str(database)] = bus
    return bus
