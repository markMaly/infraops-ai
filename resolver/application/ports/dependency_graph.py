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


def dependency_port_impact(*args, **kwargs):
    return invoke_dependency_graph("dependency_impact", *args, **kwargs)


def dependency_port_unified_decision(*args, **kwargs):
    return invoke_dependency_graph("dependency_unified_decision", *args, **kwargs)


def dependency_port_health_snapshot(*args, **kwargs):
    return invoke_dependency_graph("dependency_health_snapshot", *args, **kwargs)


def dependency_port_health_project(*args, **kwargs):
    return invoke_dependency_graph("dependency_health_project", *args, **kwargs)


def dependency_port_refresh_state(*args, **kwargs):
    return invoke_dependency_graph("dependency_refresh_state", *args, **kwargs)


def dependency_port_refresh_mark(*args, **kwargs):
    return invoke_dependency_graph("dependency_refresh_mark", *args, **kwargs)


def dependency_port_evidence_digest(*args, **kwargs):
    return invoke_dependency_graph("dependency_evidence_digest", *args, **kwargs)


def dependency_port_learn_from_history(*args, **kwargs):
    return invoke_dependency_graph("dependency_learn_from_history", *args, **kwargs)


def dependency_port_candidate_list(*args, **kwargs):
    return invoke_dependency_graph("dependency_candidate_list", *args, **kwargs)


def dependency_port_history_compare(*args, **kwargs):
    return invoke_dependency_graph("dependency_history_compare", *args, **kwargs)


def dependency_ports_ready():
    required = (
        "dependency_graph_load", "dependency_impact", "dependency_unified_decision",
        "dependency_health_snapshot", "dependency_health_project", "dependency_graph_persist",
        "dependency_discover", "dependency_learn_from_history", "dependency_candidate_list",
        "dependency_history_compare",
    )
    missing = [name for name in required if not callable(_IMPL.get(name))]
    return {"ready": not missing, "missing": missing, "authority": "none"}
