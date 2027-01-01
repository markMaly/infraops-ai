"""Attach the existing SQLite Event Bus to workspace domain publication."""

_BUSES = {}
_CONSUMERS = set()
_HANDLERS = {}
_WORKSPACE_EVENT_TYPES = (
    "preference.changed",
    "dashboard.configured",
    "incident.history_indexed",
    "jira.knowledge_synced",
    "resolution.recommended",
    "resolution.accepted",
    "resolution.rejected",
    "resolution.executed",
    "resolution.verified",
    "resolution.failed",
    "problem.recurring_detected",
    "infrastructure.risk_changed",
    "recommendation.proactive",
    "integration.configured",
    "integration.enabled",
    "integration.disabled",
    "connection.verified",
    "connection.failed",
    "authentication.failed",
    "credential.profile_created",
    "credential.reference_changed",
    "credential.rotated",
    "credential.expiration_approaching",
    "credential.revoked",
    "capabilities.changed",
    "integration.health_changed",
    "credential.provider_unavailable",
    "credential.provider_restored",
    "credential.vault_locked",
    "credential.binding_changed",
    "credential.validation_failed",
    "credential.validation_succeeded",
    "credential.rotation_required",
    "credential.rotation_completed",
    "credential.sync_requested",
    "credential.sync_started",
    "credential.sync_completed",
    "credential.sync_failed",
    "credential.provider_rate_limited",
    "credential.circuit_opened",
    "credential.circuit_recovered",
    "credential.update_available",
    "credential.provisioned",
    "credential.expired",
)


def workspace_event_bus(database):
    return _BUSES.get(str(database))


def bind_workspace_event_handler(database, handler):
    _HANDLERS[str(database)] = handler


def _default_workspace_handler(database):
    def handle(event):
        consume = globals().get("workspace_consume_pending")
        if callable(consume):
            consume(database)
        return {"ok": True, "persisted": True, "event_id": (event or {}).get("event_id")}
    return handle


def register_workspace_event_consumer(database, bus=None):
    """Register the workspace consumer on the existing bus without draining recovery events."""
    bus = bus or attach_workspace_event_bus(database)
    if bus is None:
        return None
    key = str(database)
    handler = _HANDLERS.get(key) or _default_workspace_handler(database)
    if key not in _CONSUMERS and hasattr(bus, "register_consumer"):
        bus.register_consumer(
            consumer_id="workspace.projection",
            handler=handler,
            event_types=_WORKSPACE_EVENT_TYPES,
            mutates=False,
            kind="observational",
            allow_noop=True,
        )
        _CONSUMERS.add(key)
    return bus


def start_workspace_event_consumption(database, bus=None):
    """Register the production workspace consumer once and drain the existing outbox."""
    bus = register_workspace_event_consumer(database, bus)
    if bus is None:
        return None
    if hasattr(bus, "drain_outbox"):
        for _ in range(50):
            result = bus.drain_outbox(max_batch=50) or {}
            if not result.get("delivered") and not result.get("claimed"):
                break
    return bus


def attach_workspace_event_bus(database, bus=None):
    current = workspace_event_bus(database)
    if current is not None:
        return current
    if bus is None:
        existing = globals().get("recovery_event_bus")
        if callable(existing):
            bus = existing(database)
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
