"""Cache-aside reads, warmup, prefetch, diagnostics, and self-healing."""
import time

from resolver.application.ports.cache import (
    cache_port_begin_load as cache_begin_load,
    cache_port_end_load as cache_end_load,
    cache_port_get,
    cache_port_metric_add as cache_metric_add,
    cache_port_metrics_snapshot as cache_metrics_snapshot,
    cache_port_metrics_text as cache_metrics_text,
    cache_port_redis_get as cache_redis_get,
    cache_port_redis_set as cache_redis_set,
    cache_port_redis_stats as cache_redis_stats,
    cache_port_reset as cache_memory_reset,
    cache_port_revision as cache_revision,
    cache_port_set,
    cache_port_stats,
)
from resolver.application.services.cache_policy import (
    cache_build_key,
    cache_kind_allowed,
    cache_negative_allowed,
    cache_runtime_config,
    cache_swr_allowed,
    cache_ttl_for,
)
from resolver.application.use_cases.cache_invalidation import (
    cache_admin_status,
    cache_invalidation_diagnostics,
    cache_performance_mode,
    cache_prefetch_cancelled,
)


def cache_aside_get(kind, loader, *, environment="default", site=None, user_id=None, entity=None, filters=None, revisions=None, tags=None):
    cfg = cache_runtime_config()
    if not cfg["enabled"] or not cache_kind_allowed(kind):
        return {"value": loader(), "cached": False, "reason": "bypass"}
    key = cache_build_key(
        kind=kind, environment=environment, site=site, user_id=user_id,
        entity=entity, filters=filters, revisions=revisions,
    )
    revision = cache_revision(key)
    hit = cache_port_get(key, min_revision=revision)
    if hit is None:
        redis_hit = cache_redis_get(key, min_revision=revision)
        if redis_hit:
            hit = redis_hit
            cache_port_set(key, redis_hit.get("value"), ttl_seconds=5, revision=redis_hit.get("revision") or revision, tags=tags, kind=kind)
    if hit is not None:
        cache_metric_add("queries_avoided_total")
        return {"value": hit.get("value"), "cached": True, "revision": hit.get("revision"), "freshness": hit.get("freshness") or "fresh"}
    flight = cache_begin_load(key, revision)
    try:
        if not flight["owner"]:
            raced = cache_port_get(key, min_revision=revision)
            if raced is not None:
                return {"value": raced.get("value"), "cached": True, "revision": raced.get("revision"), "freshness": "fresh"}
        started_revision = cache_revision(key)
        value = loader()
        ttl = cache_ttl_for(kind, incident_active=cache_performance_mode() != "normal")
        negative = value in (None, [], {}, ())
        if negative and not cache_negative_allowed(kind):
            return {"value": value, "cached": False, "reason": "negative_not_allowed"}
        stored = cache_port_set(
            key, value, ttl_seconds=ttl["ttl_seconds"], revision=started_revision,
            tags=tags, kind=kind, negative=negative,
        )
        if stored.get("stored"):
            cache_redis_set(key, value, ttl_seconds=ttl["ttl_seconds"], revision=started_revision, tags=tags, kind=kind)
        return {
            "value": value,
            "cached": False,
            "policy": ttl,
            "stored": stored,
            "swr_allowed": cache_swr_allowed(kind),
        }
    finally:
        cache_end_load(key)


def cache_get_many(keys, *, min_revision=None):
    from resolver.application.ports.cache import cache_port_get_many
    return cache_port_get_many(keys, min_revision=min_revision)


def cache_set_many(entries):
    from resolver.application.ports.cache import cache_port_set_many
    return cache_port_set_many(entries)


def cache_warmup(database, loader, *, environment="default"):
    cfg = cache_runtime_config()
    if not cfg["warmup_enabled"] or not cfg["enabled"]:
        return {"warmed": False, "reason": "disabled", "blocks_readiness": False}
    try:
        cache_aside_get("dashboard", loader, environment=environment, tags=("dashboard", "dashboard:" + environment))
        return {"warmed": True, "blocks_readiness": False}
    except Exception as exc:
        return {"warmed": False, "reason": type(exc).__name__, "blocks_readiness": False}


def cache_prefetch(kind, loader, **kwargs):
    cfg = cache_runtime_config()
    if not cfg["prefetch_enabled"] or cache_performance_mode() != "normal" or cache_prefetch_cancelled():
        return {"prefetched": False, "reason": "suspended"}
    cache_aside_get(kind, loader, **kwargs)
    return {"prefetched": True}


def cache_heal_corrupt(key):
    from resolver.application.ports.cache import cache_port_delete
    cache_port_delete(key)
    return {"healed": True, "authoritative_data_modified": False, "flushed_all": False}


def cache_explain(question, metrics=None):
    snap = metrics or cache_metrics_snapshot()
    text = str(question or "").strip().lower()
    diagnostics = cache_invalidation_diagnostics(5)
    last = diagnostics[-1] if diagnostics else None
    if "redis" in text:
        redis = cache_redis_stats()
        return {"answer": "Redis is available." if redis.get("available") else "Redis is unavailable; L1 and authoritative reads continue.", "evidence": redis}
    if "star" in text or "staré" in text or "old" in text:
        return {
            "answer": "Displayed data follows authoritative revisions. A stale view means the last invalidation has not refreshed this projection yet, or TTL fallback is still in range.",
            "last_invalidation": last,
            "metrics": {"hits": snap.get("hits"), "misses": snap.get("misses")},
        }
    if "ušetr" in text or "saved" in text or "queries" in text:
        return {"answer": "Avoided database work is counted only from measured cache hits.", "queries_avoided_total": snap.get("queries_avoided_total"), "measured": True}
    return {"answer": "Cache diagnostics use current metrics and recorded invalidation events.", "status": cache_admin_status(), "prometheus": cache_metrics_text()}


def cache_admin_action(action, payload=None):
    payload = payload if isinstance(payload, dict) else {}
    from resolver.application.use_cases.cache_invalidation import cache_invalidate_environment, cache_invalidate_key, cache_flush_pending
    if action == "invalidate_entity":
        return cache_invalidate_key(payload.get("key") or "")
    if action == "invalidate_environment":
        return cache_invalidate_environment(payload.get("environment") or "default")
    if action == "reconcile":
        return cache_flush_pending()
    if action == "validate_redis":
        return cache_redis_stats()
    if action == "reset_stats":
        cache_memory_reset()
        return {"reset": True}
    if action == "status":
        return cache_admin_status()
    raise ValueError("unknown_cache_action")
