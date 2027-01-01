"""Ports for recovery memory. Infrastructure registers the implementations."""

_IMPL = {}


def bind_recovery_memory(**functions):
    _IMPL.update(functions)


def invoke_recovery_memory(name, *args, **kwargs):
    fn = _IMPL.get(name)
    if not callable(fn):
        raise RuntimeError("recovery_memory_unbound:" + name)
    return fn(*args, **kwargs)


def recovery_port_memory_lookup(*args, **kwargs):
    return invoke_recovery_memory("adaptive_memory_lookup", *args, **kwargs)


def recovery_port_failed_attempt_lookup(*args, **kwargs):
    return invoke_recovery_memory("adaptive_failed_attempt_lookup", *args, **kwargs)


def recovery_port_cooldown_get(*args, **kwargs):
    return invoke_recovery_memory("adaptive_cooldown_get", *args, **kwargs)


def recovery_port_persist_decision(*args, **kwargs):
    return invoke_recovery_memory("adaptive_persist_decision", *args, **kwargs)


def recovery_port_runtime_restrictions(*args, **kwargs):
    return invoke_recovery_memory("adaptive_runtime_restrictions", *args, **kwargs)


def recovery_port_open_database(*args, **kwargs):
    return invoke_recovery_memory("open_recovery_database", *args, **kwargs)


def recovery_port_latest_feedback(*args, **kwargs):
    return invoke_recovery_memory("adaptive_latest_feedback", *args, **kwargs)


def recovery_port_diagnostic_plan(*args, **kwargs):
    return invoke_recovery_memory("adaptive_diagnostic_plan", *args, **kwargs)
