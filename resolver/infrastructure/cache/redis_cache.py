"""Optional Redis L2 cache. Redis is never a mandatory deployment dependency."""
import json
import os
import threading

from resolver.application.services.cache_policy import cache_kind_allowed, cache_runtime_config

_LOCK = threading.RLock()
_CLIENT = None
_AVAILABLE = False
_ERRORS = 0
_OPS = 0


def _redis_timeout(cfg):
    return max(0.02, float(cfg["redis_timeout_ms"]) / 1000.0)


def cache_redis_reset():
    global _CLIENT, _AVAILABLE, _ERRORS, _OPS
    with _LOCK:
        client = _CLIENT
        _CLIENT = None
        _AVAILABLE = False
        _ERRORS = 0
        _OPS = 0
    if client is not None:
        try:
            client.close()
        except Exception:
            pass


def cache_redis_connect(environ=None):
    global _CLIENT, _AVAILABLE, _ERRORS
    cfg = cache_runtime_config(environ)
    if not cfg["redis_enabled"]:
        _AVAILABLE = False
        return None
    url = ((environ or os.environ).get("INFRAOPS_CACHE_REDIS_URL") or "").strip()
    if not url:
        _AVAILABLE = False
        return None
    try:
        import redis
    except Exception:
        _AVAILABLE = False
        return None
    timeout = _redis_timeout(cfg)
    try:
        client = redis.Redis.from_url(
            url,
            socket_connect_timeout=timeout,
            socket_timeout=timeout,
            decode_responses=True,
            health_check_interval=30,
        )
        client.ping()
        with _LOCK:
            _CLIENT = client
            _AVAILABLE = True
        return client
    except Exception:
        with _LOCK:
            _CLIENT = None
            _AVAILABLE = False
            _ERRORS += 1
        return None


def _client():
    with _LOCK:
        if _CLIENT is not None and _AVAILABLE:
            return _CLIENT
    return cache_redis_connect()


def cache_redis_available():
    return _client() is not None


def cache_redis_get(key, *, min_revision=None):
    global _ERRORS, _OPS
    client = _client()
    if client is None:
        return None
    try:
        raw = client.get("infraops:cache:" + key)
        _OPS += 1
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
        _ERRORS += 1
        return None


def cache_redis_set(key, value, *, ttl_seconds, revision=0, tags=None, kind=None):
    global _ERRORS, _OPS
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
        _OPS += 1
        return {"stored": True}
    except Exception:
        _ERRORS += 1
        return {"stored": False, "reason": "redis_error"}


def cache_redis_delete(key):
    global _ERRORS, _OPS
    client = _client()
    if client is None:
        return {"deleted": False, "reason": "redis_unavailable"}
    try:
        client.delete("infraops:cache:" + key)
        client.incr("infraops:rev:" + key)
        _OPS += 1
        return {"deleted": True}
    except Exception:
        _ERRORS += 1
        return {"deleted": False, "reason": "redis_error"}


def cache_redis_invalidate_tags(tags):
    global _ERRORS, _OPS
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
        _OPS += 1
        return {"count": deleted}
    except Exception:
        _ERRORS += 1
        return {"count": 0, "reason": "redis_error"}


def cache_redis_publish_invalidation(payload):
    client = _client()
    if client is None:
        return False
    try:
        client.publish("infraops:cache:invalidate", json.dumps(payload, default=str))
        return True
    except Exception:
        return False


def cache_redis_stats():
    return {
        "available": cache_redis_available(),
        "errors": _ERRORS,
        "operations": _OPS,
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
)
