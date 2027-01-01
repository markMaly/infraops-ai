"""Ports for workspace persistence. Infrastructure registers the implementations."""

_WORKSPACE_STORE_IMPL = {}


def bind_workspace_store(**functions):
    _WORKSPACE_STORE_IMPL.update(functions)


def invoke_workspace_store(name, *args, **kwargs):
    fn = _WORKSPACE_STORE_IMPL.get(name)
    if not callable(fn):
        fn = globals().get(name)
    if not callable(fn):
        raise RuntimeError("workspace_store_unbound:" + name)
    return fn(*args, **kwargs)


def workspace_port_ensure_schema(*args, **kwargs):
    return invoke_workspace_store("workspace_ensure_schema", *args, **kwargs)


def workspace_port_sqlite(*args, **kwargs):
    return invoke_workspace_store("workspace_sqlite", *args, **kwargs)


def workspace_port_append_event(*args, **kwargs):
    return invoke_workspace_store("workspace_append_event", *args, **kwargs)


def workspace_port_mark_event_processed(*args, **kwargs):
    return invoke_workspace_store("workspace_mark_event_processed", *args, **kwargs)


def workspace_port_replay_events(*args, **kwargs):
    return invoke_workspace_store("workspace_replay_events", *args, **kwargs)


def workspace_port_bind_handler(database, handler):
    fn = _WORKSPACE_STORE_IMPL.get("bind_workspace_event_handler")
    if not callable(fn):
        fn = globals().get("bind_workspace_event_handler")
    if not callable(fn):
        return None
    return fn(database, handler)


def workspace_port_start_consumption(database, bus=None):
    fn = _WORKSPACE_STORE_IMPL.get("start_workspace_event_consumption")
    if not callable(fn):
        fn = globals().get("start_workspace_event_consumption")
    if not callable(fn):
        return None
    return fn(database, bus)


def workspace_port_event_bus(database):
    fn = _WORKSPACE_STORE_IMPL.get("attach_workspace_event_bus")
    if not callable(fn):
        fn = globals().get("attach_workspace_event_bus")
    if not callable(fn):
        return None
    return fn(database)
