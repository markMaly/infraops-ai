"""Ports for dependency graph persistence and observation collection."""

_IMPL = {}


def bind_dependency_graph(**functions):
    _IMPL.update(functions)


def invoke_dependency_graph(name, *args, **kwargs):
    fn = _IMPL.get(name)
    if not callable(fn):
        raise RuntimeError("dependency_graph_unbound:" + name)
    return fn(*args, **kwargs)


def dependency_port_discover(*args, **kwargs):
    return invoke_dependency_graph("dependency_discover", *args, **kwargs)


def dependency_port_graph_persist(*args, **kwargs):
    return invoke_dependency_graph("dependency_graph_persist", *args, **kwargs)


def dependency_port_graph_load(*args, **kwargs):
    return invoke_dependency_graph("dependency_graph_load", *args, **kwargs)


def dependency_port_ensure_schema(*args, **kwargs):
    return invoke_dependency_graph("dependency_intelligence_ensure_schema", *args, **kwargs)


def dependency_port_open_database(*args, **kwargs):
    return invoke_dependency_graph("open_dependency_database", *args, **kwargs)
