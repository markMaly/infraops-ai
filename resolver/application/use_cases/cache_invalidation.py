"""Centralized event-driven cache invalidation. TTL remains a fallback."""
import threading
import time

from resolver.application.ports.cache import (
    cache_port_clear_scope,
    cache_port_delete,
    cache_port_invalidate_tags,
    cache_port_metric_add as cache_metric_add,
    cache_port_redis_delete as cache_redis_delete,
    cache_port_redis_invalidate_tags as cache_redis_invalidate_tags,
    cache_port_redis_publish as cache_redis_publish_invalidation,
    cache_port_revision as cache_revision,
    cache_port_stats,
)
from resolver.application.services.cache_policy import cache_runtime_config

EVENT_CACHE_TAGS = {
    "incident.created": ("incidents", "dashboard", "recommendations"),
    "incident.updated": ("incidents", "dashboard", "recommendations"),
    "incident.resolved": ("incidents", "dashboard", "recovery", "recurring", "recommendations"),
    "incident.reopened": ("incidents", "dashboard", "recommendations"),
    "incident.history_indexed": ("jira", "similarity", "recommendations", "recurring"),
    "incident.detected": ("incidents", "dashboard", "recommendations"),
    "incident.correlated": ("incidents", "dashboard", "recommendations"),
    "incident.evidence_updated": ("incidents", "dashboard", "recommendations"),
    "incident.diagnosis_completed": ("incidents", "dashboard", "recommendations"),
    "recovery.plan_created": ("recovery", "recommendations", "dashboard"),
    "recovery.authorization_evaluated": ("recovery", "dashboard"),
    "knowledge.updated": ("jira", "similarity", "recommendations"),
    "operator.feedback_recorded": ("recovery", "recommendations"),
    "jira.knowledge_synced": ("jira", "similarity", "recommendations", "recurring", "dashboard"),
    "preference.changed": ("preferences",),
    "dashboard.configured": ("preferences", "dashboard"),
    "integration.configured": ("integrations", "dashboard"),
    "integration.enabled": ("integrations",),
    "integration.disabled": ("integrations",),
    "integration.health_changed": ("integrations", "health", "dashboard"),
    "credential.rotated": ("credentials", "integrations"),
    "credential.revoked": ("credentials", "integrations"),
    "credential.rotation_completed": ("credentials", "integrations"),
    "problem.recurring_detected": ("recurring", "dashboard"),
    "resolution.verified": ("recovery", "recommendations", "dashboard"),
    "resolution.failed": ("recovery", "recommendations", "dashboard"),
    "resolution.executed": ("recovery", "dashboard"),
    "infrastructure.risk_changed": ("health", "dashboard", "recommendations", "topology"),
    "connection.verified": ("integrations",),
    "connection.failed": ("integrations", "health"),
    "capabilities.changed": ("integrations", "topology"),
}

SECURITY_EVENTS = frozenset({
    "credential.revoked",
    "credential.rotated",
    "authentication.failed",
})

_CACHE_INVALIDATION_LOCK = threading.RLock()
_CACHE_INVALIDATION_PENDING_TAGS = set()
_CACHE_INVALIDATION_LAST_FLUSH = 0.0
_CACHE_INVALIDATION_DIAGNOSTICS = []
_CACHE_INVALIDATION_WORKER_REVISION = 0
_CACHE_INVALIDATION_MODE = "normal"
_CACHE_INVALIDATION_PREFETCH_CANCEL = threading.Event()


def cache_invalidation_diagnostics(limit=20):
    with _CACHE_INVALIDATION_LOCK:
        return list(_CACHE_INVALIDATION_DIAGNOSTICS[-max(1, min(int(limit or 20), 100)):])


def cache_performance_mode():
    return _CACHE_INVALIDATION_MODE


def cache_set_performance_mode(mode):
    global _CACHE_INVALIDATION_MODE
    if mode in ("normal", "incident_storm", "resource_pressure"):
        _CACHE_INVALIDATION_MODE = mode
    return _CACHE_INVALIDATION_MODE


def cache_prefetch_cancel():
    _CACHE_INVALIDATION_PREFETCH_CANCEL.set()


def cache_prefetch_reset():
    _CACHE_INVALIDATION_PREFETCH_CANCEL.clear()


def cache_prefetch_cancelled():
    return _CACHE_INVALIDATION_PREFETCH_CANCEL.is_set()


def _cache_invalidation_record(reason, tags, event_type=None, subject=None):
    row = {
        "reason": reason,
        "tags": list(tags),
        "event_type": event_type,
        "subject": subject,
        "at": time.time(),
        "mode": _CACHE_INVALIDATION_MODE,
    }
    with _CACHE_INVALIDATION_LOCK:
        _CACHE_INVALIDATION_DIAGNOSTICS.append(row)
        if len(_CACHE_INVALIDATION_DIAGNOSTICS) > 200:
            del _CACHE_INVALIDATION_DIAGNOSTICS[:-200]
    return row


def cache_tags_for_event(event_type, payload=None, subject=None):
    payload = payload if isinstance(payload, dict) else {}
    tags = list(EVENT_CACHE_TAGS.get(event_type) or ())
    environment = payload.get("environment")
    site = payload.get("site")
    service = payload.get("service") or subject
    user_id = payload.get("user_id") or (subject if event_type == "preference.changed" else None)
    scoped = []
    for tag in tags:
        scoped.append(tag)
        if environment:
            scoped.append(tag + ":" + str(environment))
        if site:
            scoped.append(tag + ":" + str(site))
    if service:
        scoped.append("service:" + str(service))
        scoped.append("dependency:" + str(service))
    if user_id and event_type in ("preference.changed", "dashboard.configured"):
        scoped = ["preferences:" + str(user_id), "dashboard:" + str(user_id)]
        if environment:
            scoped.append("preferences:" + str(user_id) + ":" + str(environment))
    if event_type in ("credential.revoked", "credential.rotated"):
        scoped.append("credentials")
    return tuple(dict.fromkeys(scoped))


def cache_invalidate_event(event_type, subject=None, payload=None, *, now=None, topology=None):
    stamp = time.time() if now is None else now
    payload = payload if isinstance(payload, dict) else {}
    tags = list(cache_tags_for_event(event_type, payload, subject))
    if topology and payload.get("service"):
        tags.extend(cache_transitive_tags(topology, payload.get("service")))
    tags = tuple(dict.fromkeys(tags))
    security = event_type in SECURITY_EVENTS or event_type.endswith(".revoked")
    if not security and _CACHE_INVALIDATION_MODE != "normal":
        with _CACHE_INVALIDATION_LOCK:
            _CACHE_INVALIDATION_PENDING_TAGS.update(tags)
        cache_metric_add("cache_invalidation_coalesced_total")
        return {"queued": True, "tags": list(tags), "security": False}
    return cache_flush_invalidation(tags, event_type=event_type, subject=subject, now=stamp)


def cache_flush_invalidation(tags, *, event_type=None, subject=None, now=None):
    started = time.perf_counter()
    tags = tuple(dict.fromkeys(str(tag) for tag in (tags or ()) if tag))
    local = cache_port_invalidate_tags(tags)
    redis = cache_redis_invalidate_tags(tags)
    cache_redis_publish_invalidation({"tags": list(tags), "event_type": event_type, "at": now or time.time()})
    cache_metric_add("cache_invalidation_batches_total")
    _cache_invalidation_record("event_invalidation", tags, event_type, subject)
    elapsed = time.perf_counter() - started
    return {
        "tags": list(tags),
        "local": local,
        "redis": redis,
        "latency_seconds": elapsed,
        "authority": "none",
    }


def cache_flush_pending():
    with _CACHE_INVALIDATION_LOCK:
        tags = tuple(_CACHE_INVALIDATION_PENDING_TAGS)
        _CACHE_INVALIDATION_PENDING_TAGS.clear()
    if not tags:
        return {"count": 0}
    return cache_flush_invalidation(tags, event_type="coalesced")


def cache_invalidate_user(user_id, environment=None):
    result = cache_port_clear_scope(environment=environment, user_id=user_id)
    _cache_invalidation_record("user_scope", ["user:" + str(user_id)], subject=user_id)
    return result


def cache_invalidate_environment(environment):
    result = cache_port_clear_scope(environment=environment)
    cache_redis_invalidate_tags(["dashboard:" + str(environment), "incidents:" + str(environment)])
    _cache_invalidation_record("environment_scope", ["environment:" + str(environment)])
    return result


def cache_invalidate_key(key):
    local = cache_port_delete(key)
    redis = cache_redis_delete(key)
    return {"local": local, "redis": redis, "revision": cache_revision(key)}


def cache_transitive_tags(graph, service, *, limit=64):
    """Bounded reverse traversal. Limit overflow invalidates the broader health scope."""
    nodes = {node.get("id"): node for node in (graph.get("nodes") or []) if isinstance(node, dict)}
    reverse = {}
    for edge in graph.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        reverse.setdefault(edge.get("target"), set()).add(edge.get("source"))
    seen = set()
    stack = [service]
    tags = ["health", "dashboard", "recommendations"]
    while stack:
        current = stack.pop()
        if current in seen:
            continue
        seen.add(current)
        if len(seen) > limit:
            tags.extend(["health", "topology", "dashboard", "recommendations"])
            _cache_invalidation_record("traversal_limit", tags, subject=service)
            break
        tags.append("service:" + str(current))
        tags.append("dependency:" + str(current))
        for child in reverse.get(current) or ():
            if child not in seen:
                stack.append(child)
        node = nodes.get(current) or {}
        if node.get("site"):
            tags.append("health:" + str(node.get("site")))
    return tuple(dict.fromkeys(tags))


def cache_admin_status():
    stats = cache_port_stats()
    cfg = cache_runtime_config()
    return {
        "cache": stats,
        "config": {k: v for k, v in cfg.items() if k != "redis_url_configured" or True},
        "mode": _CACHE_INVALIDATION_MODE,
        "diagnostics": cache_invalidation_diagnostics(10),
        "prefetch_enabled": cfg["prefetch_enabled"] and _CACHE_INVALIDATION_MODE == "normal",
        "production_go": False,
        "authority": "none",
        "payloads_exposed": False,
    }


def cache_observe_revision(worker_revision, current_revision):
    global _CACHE_INVALIDATION_WORKER_REVISION
    _CACHE_INVALIDATION_WORKER_REVISION = int(worker_revision or 0)
    if int(current_revision or 0) > int(worker_revision or 0):
        cache_metric_add("cache_revision_mismatches_total")
        cache_metric_add("cache_reconciliation_total")
        return {"reconcile": True, "lag": int(current_revision) - int(worker_revision)}
    return {"reconcile": False, "lag": 0}
