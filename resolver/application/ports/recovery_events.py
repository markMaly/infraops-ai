"""Publisher port for recovery lifecycle events. Infrastructure calls this port."""

_PUBLISHER = {"fn": None}


def bind_recovery_event_publisher(fn):
    _PUBLISHER["fn"] = fn


def publish_recovery_lifecycle(database, event, admit=None):
    fn = _PUBLISHER.get("fn")
    if not callable(fn):
        return {
            "published": False,
            "reason": "event_bus_unbound",
            "authority": "none",
            "physical_writes": False,
            "execution_authorized": False,
        }
    return fn(database, event, admit=admit)


def recovery_event_bus_shares_database(database):
    fn = _PUBLISHER.get("shares")
    return bool(callable(fn) and fn(database))


def bind_recovery_event_database_check(fn):
    _PUBLISHER["shares"] = fn
