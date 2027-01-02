"""Optional Redis L2 cache. Redis is never a mandatory deployment dependency."""
import json
import os
import threading

from resolver.application.services.cache_policy import cache_kind_allowed, cache_runtime_config

_WORKSPACE_REDIS_LOCK = threading.RLock()
_WORKSPACE_REDIS_CLIENT = None
_WORKSPACE_REDIS_AVAILABLE = False
_WORKSPACE_REDIS_ERRORS = 0
_WORKSPACE_REDIS_OPS = 0


def _workspace_redis_timeout(cfg):
    return max(0.02, float(cfg["redis_timeout_ms"]) / 1000.0)


def cache_redis_reset():
    global _WORKSPACE_REDIS_CLIENT, _WORKSPACE_REDIS_AVAILABLE, _WORKSPACE_REDIS_ERRORS, _WORKSPACE_REDIS_OPS
    with _WORKSPACE_REDIS_LOCK:
        client = _WORKSPACE_REDIS_CLIENT
        _WORKSPACE_REDIS_CLIENT = None
        _WORKSPACE_REDIS_AVAILABLE = False
        _WORKSPACE_REDIS_ERRORS = 0
        _WORKSPACE_REDIS_OPS = 0
    if client is not None:
        try:
            client.close()
        except Exception:
            pass


def cache_redis_connect(environ=None):
    global _WORKSPACE_REDIS_CLIENT, _WORKSPACE_REDIS_AVAILABLE, _WORKSPACE_REDIS_ERRORS
    cfg = cache_runtime_config(environ)
    if not cfg["redis_enabled"]:
        _WORKSPACE_REDIS_AVAILABLE = False
        return None
    url = ((environ or os.environ).get("INFRAOPS_CACHE_REDIS_URL") or "").strip()
    if not url:
        _WORKSPACE_REDIS_AVAILABLE = False
        return None
    try:
        import redis
    except Exception:
        _WORKSPACE_REDIS_AVAILABLE = False
        return None
    timeout = _workspace_redis_timeout(cfg)
    try:
        client = redis.Redis.from_url(
            url,
            socket_connect_timeout=timeout,
            socket_timeout=timeout,
            decode_responses=True,
            health_check_interval=30,
        )
        client.ping()
        with _WORKSPACE_REDIS_LOCK:
            _WORKSPACE_REDIS_CLIENT = client
            _WORKSPACE_REDIS_AVAILABLE = True
        return client
    except Exception:
        with _WORKSPACE_REDIS_LOCK:
            _WORKSPACE_REDIS_CLIENT = None
            _WORKSPACE_REDIS_AVAILABLE = False
            _WORKSPACE_REDIS_ERRORS += 1
        return None


def _client():
    with _WORKSPACE_REDIS_LOCK:
        if _WORKSPACE_REDIS_CLIENT is not None and _WORKSPACE_REDIS_AVAILABLE:
            return _WORKSPACE_REDIS_CLIENT
    return cache_redis_connect()


def cache_redis_available():
    return _client() is not None


def cache_redis_get(key, *, min_revision=None):
    global _WORKSPACE_REDIS_ERRORS, _WORKSPACE_REDIS_OPS
    client = _client()
    if client is None:
        return None
    try:
        raw = client.get("infraops:cache:" + key)
        _WORKSPACE_REDIS_OPS += 1
        if not raw:
            return None
        payload = json.loads(raw)
        if not isinstance(payload, dict) or "value" not in payload:
            cache_redis_delete(key)
            return None
        if min_revision is not None and int(payload.get("revision") or 0) < int(min_revision):
            return None
        return payload
    except Exception:
        _WORKSPACE_REDIS_ERRORS += 1
        return None


def cache_redis_set(key, value, *, ttl_seconds, revision=0, tags=None, kind=None):
    global _WORKSPACE_REDIS_ERRORS, _WORKSPACE_REDIS_OPS
    if kind and not cache_kind_allowed(kind):
        return {"stored": False, "reason": "non_cacheable"}
    client = _client()
    if client is None:
        return {"stored": False, "reason": "redis_unavailable"}
    payload = {
        "value": value,
        "revision": int(revision or 0),
        "tags": list(tags or ()),
        "kind": kind,
        "schema": "1",
    }
    try:
        pipe = client.pipeline()
        current_raw = client.get("infraops:rev:" + key)
        current = int(current_raw or 0)
        if int(revision or 0) < current:
            return {"stored": False, "reason": "stale_revision"}
        encoded = json.dumps(payload, default=str, separators=(",", ":"))
        pipe.set("infraops:cache:" + key, encoded, ex=max(1, int(ttl_seconds or 1)))
        pipe.set("infraops:rev:" + key, str(int(revision or 0)), ex=max(1, int(ttl_seconds or 1) + 30))
        for tag in tags or ():
            pipe.sadd("infraops:tag:" + str(tag), key)
            pipe.expire("infraops:tag:" + str(tag), max(1, int(ttl_seconds or 1) + 30))
        pipe.execute()
        _WORKSPACE_REDIS_OPS += 1
        return {"stored": True}
    except Exception:
        _WORKSPACE_REDIS_ERRORS += 1
        return {"stored": False, "reason": "redis_error"}


def cache_redis_delete(key):
    global _WORKSPACE_REDIS_ERRORS, _WORKSPACE_REDIS_OPS
    client = _client()
    if client is None:
        return {"deleted": False, "reason": "redis_unavailable"}
    try:
        client.delete("infraops:cache:" + key)
        client.incr("infraops:rev:" + key)
        _WORKSPACE_REDIS_OPS += 1
        return {"deleted": True}
    except Exception:
        _WORKSPACE_REDIS_ERRORS += 1
        return {"deleted": False, "reason": "redis_error"}


def cache_redis_invalidate_tags(tags):
    global _WORKSPACE_REDIS_ERRORS, _WORKSPACE_REDIS_OPS
    client = _client()
    if client is None:
        return {"count": 0, "reason": "redis_unavailable"}
    deleted = 0
    try:
        for tag in tags or ():
            members = client.smembers("infraops:tag:" + str(tag)) or []
            for key in members:
                client.delete("infraops:cache:" + key)
                client.incr("infraops:rev:" + key)
                deleted += 1
            client.delete("infraops:tag:" + str(tag))
        _WORKSPACE_REDIS_OPS += 1
        return {"count": deleted}
    except Exception:
        _WORKSPACE_REDIS_ERRORS += 1
        return {"count": 0, "reason": "redis_error"}


def cache_redis_apply_invalidation(payload):
    payload = payload if isinstance(payload, dict) else {}
    tags = payload.get("tags") or ()
    from resolver.infrastructure.cache.memory import workspace_cache_invalidate_tags
    return workspace_cache_invalidate_tags(tags)


def cache_redis_publish_invalidation(payload):
    client = _client()
    if client is None:
        return False
    try:
        client.publish("infraops:cache:invalidate", json.dumps(payload, default=str))
        return True
    except Exception:
        return False


def cache_redis_start_listener():
    client = _client()
    if client is None:
        return {"started": False, "reason": "redis_unavailable"}
    if getattr(cache_redis_start_listener, "_started", False):
        return {"started": True, "reason": "already_running"}

    def _loop():
        try:
            pubsub = client.pubsub(ignore_subscribe_messages=True)
            pubsub.subscribe("infraops:cache:invalidate")
            for message in pubsub.listen():
                if not isinstance(message, dict) or message.get("type") != "message":
                    continue
                try:
                    payload = json.loads(message.get("data") or "{}")
                except Exception:
                    payload = {}
                cache_redis_apply_invalidation(payload)
        except Exception:
            return

    thread = threading.Thread(target=_loop, name="workspace-cache-invalidation", daemon=True)
    thread.start()
    cache_redis_start_listener._started = True
    return {"started": True}


def cache_redis_stats():
    return {
        "available": cache_redis_available(),
        "errors": _WORKSPACE_REDIS_ERRORS,
        "operations": _WORKSPACE_REDIS_OPS,
        "mandatory": False,
    }


from resolver.application.ports.cache import bind_cache

bind_cache(
    cache_redis_get=cache_redis_get,
    cache_redis_set=cache_redis_set,
    cache_redis_delete=cache_redis_delete,
    cache_redis_invalidate_tags=cache_redis_invalidate_tags,
    cache_redis_publish_invalidation=cache_redis_publish_invalidation,
    cache_redis_stats=cache_redis_stats,
    cache_redis_apply_invalidation=cache_redis_apply_invalidation,
    cache_redis_start_listener=cache_redis_start_listener,
)
