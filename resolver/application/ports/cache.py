"""Cache port. Infrastructure registers L1/L2 implementations."""

_WORKSPACE_CACHE_IMPL = {}


def bind_cache(**functions):
    _WORKSPACE_CACHE_IMPL.update(functions)


def invoke_cache(name, *args, **kwargs):
    fn = _WORKSPACE_CACHE_IMPL.get(name)
    if not callable(fn):
        fn = globals().get(name)
    if not callable(fn):
        if name.startswith("cache_redis_") or name.startswith("cache_metric"):
            return None
        raise RuntimeError("cache_unbound:" + name)
    return fn(*args, **kwargs)


def cache_port_get(*args, **kwargs):
    return invoke_cache("cache_get", *args, **kwargs)


def cache_port_get_many(*args, **kwargs):
    return invoke_cache("cache_get_many", *args, **kwargs) or {}


def cache_port_set(*args, **kwargs):
    return invoke_cache("cache_set", *args, **kwargs)


def cache_port_set_many(*args, **kwargs):
    return invoke_cache("cache_set_many", *args, **kwargs) or {"stored": [], "count": 0}


def cache_port_delete(*args, **kwargs):
    return invoke_cache("cache_delete", *args, **kwargs)


def cache_port_invalidate_tags(*args, **kwargs):
    return invoke_cache("cache_invalidate_tags", *args, **kwargs)


def cache_port_stats(*args, **kwargs):
    return invoke_cache("cache_stats", *args, **kwargs)


def cache_port_clear_scope(*args, **kwargs):
    return invoke_cache("cache_clear_scope", *args, **kwargs)


def cache_port_revision(*args, **kwargs):
    return invoke_cache("cache_revision", *args, **kwargs) or 0


def cache_port_begin_load(*args, **kwargs):
    return invoke_cache("cache_begin_load", *args, **kwargs) or {"owner": True, "revision": 0}


def cache_port_end_load(*args, **kwargs):
    return invoke_cache("cache_end_load", *args, **kwargs)


def cache_port_reset(*args, **kwargs):
    return invoke_cache("cache_memory_reset", *args, **kwargs)


def cache_port_redis_get(*args, **kwargs):
    return invoke_cache("cache_redis_get", *args, **kwargs)


def cache_port_redis_set(*args, **kwargs):
    return invoke_cache("cache_redis_set", *args, **kwargs) or {"stored": False, "reason": "redis_unavailable"}


def cache_port_redis_delete(*args, **kwargs):
    return invoke_cache("cache_redis_delete", *args, **kwargs) or {"deleted": False}


def cache_port_redis_invalidate_tags(*args, **kwargs):
    return invoke_cache("cache_redis_invalidate_tags", *args, **kwargs) or {"count": 0}


def cache_port_redis_publish(*args, **kwargs):
    return invoke_cache("cache_redis_publish_invalidation", *args, **kwargs)


def cache_port_redis_stats(*args, **kwargs):
    return invoke_cache("cache_redis_stats", *args, **kwargs) or {"available": False, "errors": 0, "operations": 0, "mandatory": False}


def cache_port_metric_add(*args, **kwargs):
    return invoke_cache("cache_metric_add", *args, **kwargs)


def cache_port_metric_set(*args, **kwargs):
    return invoke_cache("cache_metric_set", *args, **kwargs)


def cache_port_metrics_snapshot(*args, **kwargs):
    return invoke_cache("cache_metrics_snapshot", *args, **kwargs) or {}


def cache_port_metrics_text(*args, **kwargs):
    return invoke_cache("cache_metrics_text", *args, **kwargs) or ""
