"""Ports for integration management persistence."""

_INTEGRATION_MANAGEMENT_IMPL = {}


def bind_integration_management(**functions):
    _INTEGRATION_MANAGEMENT_IMPL.update(functions)


def invoke_integration_management(name, *args, **kwargs):
    fn = _INTEGRATION_MANAGEMENT_IMPL.get(name)
    if not callable(fn):
        raise RuntimeError("integration_management_unbound:" + name)
    return fn(*args, **kwargs)


def integration_port_store(database):
    return invoke_integration_management("open_store", database)


def integration_port_secret_provider(name, store):
    return invoke_integration_management("secret_provider_for", name, store)


def integration_port_nordpass(name, *args, **kwargs):
    return invoke_integration_management(name, *args, **kwargs)
