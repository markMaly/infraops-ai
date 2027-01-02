"""Process-local bounded LRU cache with tags, revisions, and single-flight."""
import json
import threading
import time
from collections import OrderedDict

from resolver.application.services.cache_policy import cache_kind_allowed, cache_runtime_config

_LOCK = threading.RLock()
_STORE = OrderedDict()
_TAGS = {}
_REVISIONS = {}
_FLIGHT = {}
_STATS = {
    "hits": 0,
    "misses": 0,
    "evictions": 0,
    "invalidations": 0,
    "stale_write_rejections": 0,
    "memory_bytes": 0,
    "singleflight_waiters": 0,
}


def _now():
    return time.time()


def _size_of(value):
    try:
        return len(json.dumps(value, default=str, separators=(",", ":")))
    except Exception:
        return 0


def cache_memory_reset():
    with _LOCK:
        _STORE.clear()
        _TAGS.clear()
        _REVISIONS.clear()
        _FLIGHT.clear()
        for key in list(_STATS):
            _STATS[key] = 0


def _evict_if_needed(cfg):
    max_entries = cfg["l1_max_entries"]
    max_bytes = cfg["l1_max_memory_mb"] * 1024 * 1024
    while _STORE and (len(_STORE) > max_entries or _STATS["memory_bytes"] > max_bytes):
        expired = None
        for key, entry in _STORE.items():
            if entry["expires_at"] <= _now():
                expired = key
                break
        victim = expired or next(iter(_STORE))
        _drop(victim, eviction=True)


def _drop(key, eviction=False):
    entry = _STORE.pop(key, None)
    if not entry:
        return
    _STATS["memory_bytes"] = max(0, _STATS["memory_bytes"] - int(entry.get("size") or 0))
    if eviction:
        _STATS["evictions"] += 1
    for tag in entry.get("tags") or ():
        bucket = _TAGS.get(tag)
        if bucket:
            bucket.discard(key)
            if not bucket:
                _TAGS.pop(tag, None)


def cache_get(key, *, min_revision=None):
    cfg = cache_runtime_config()
    if not cfg["enabled"]:
        _STATS["misses"] += 1
        return None
    with _LOCK:
        entry = _STORE.get(key)
        if not entry:
            _STATS["misses"] += 1
            return None
        if entry["expires_at"] <= _now():
            _drop(key, eviction=True)
            _STATS["misses"] += 1
            return None
        if min_revision is not None and int(entry.get("revision") or 0) < int(min_revision):
            _drop(key)
            _STATS["misses"] += 1
            return None
        _STORE.move_to_end(key)
        entry["last_access"] = _now()
        entry["access_count"] = int(entry.get("access_count") or 0) + 1
        _STATS["hits"] += 1
        return {
            "value": entry["value"],
            "revision": entry.get("revision") or 0,
            "tags": list(entry.get("tags") or ()),
            "created_at": entry.get("created_at"),
            "expires_at": entry.get("expires_at"),
            "kind": entry.get("kind"),
            "freshness": "fresh",
        }


def cache_set(key, value, *, ttl_seconds, revision=0, tags=None, kind=None, negative=False):
    cfg = cache_runtime_config()
    if not cfg["enabled"]:
        return {"stored": False, "reason": "cache_disabled"}
    if kind and not cache_kind_allowed(kind):
        return {"stored": False, "reason": "non_cacheable"}
    size = _size_of(value)
    if size > cfg["max_object_bytes"]:
        return {"stored": False, "reason": "object_too_large"}
    stamp = _now()
    tags = tuple(sorted({str(tag) for tag in (tags or ()) if tag}))
    with _LOCK:
        current_rev = int(_REVISIONS.get(key) or 0)
        if int(revision or 0) < current_rev:
            _STATS["stale_write_rejections"] += 1
            return {"stored": False, "reason": "stale_revision", "current_revision": current_rev}
        if key in _STORE:
            _drop(key)
        entry = {
            "value": value,
            "revision": int(revision or 0),
            "tags": tags,
            "kind": kind,
            "negative": bool(negative),
            "created_at": stamp,
            "expires_at": stamp + max(1, int(ttl_seconds or 1)),
            "last_access": stamp,
            "access_count": 0,
            "size": size,
        }
        _STORE[key] = entry
        _STATS["memory_bytes"] += size
        _REVISIONS[key] = max(current_rev, int(revision or 0))
        for tag in tags:
            _TAGS.setdefault(tag, set()).add(key)
        _evict_if_needed(cfg)
        return {"stored": True, "revision": entry["revision"], "expires_at": entry["expires_at"]}


def cache_delete(key):
    with _LOCK:
        existed = key in _STORE
        _drop(key)
        _REVISIONS[key] = int(_REVISIONS.get(key) or 0) + 1
        if existed:
            _STATS["invalidations"] += 1
        return {"deleted": existed, "revision": _REVISIONS[key]}


def cache_invalidate_tags(tags):
    tags = [str(tag) for tag in (tags or ()) if tag]
    deleted = []
    with _LOCK:
        keys = set()
        for tag in tags:
            keys.update(_TAGS.get(tag) or ())
        for key in keys:
            _drop(key)
            _REVISIONS[key] = int(_REVISIONS.get(key) or 0) + 1
            deleted.append(key)
        _STATS["invalidations"] += len(deleted)
    return {"deleted": deleted, "count": len(deleted)}


def cache_clear_scope(*, environment=None, user_id=None):
    deleted = []
    with _LOCK:
        for key in list(_STORE):
            parts = key.split("|")
            env_ok = environment is None or (len(parts) > 4 and parts[4] == str(environment))
            user_ok = user_id is None or (len(parts) > 6 and parts[6] == str(user_id))
            if env_ok and user_ok:
                _drop(key)
                deleted.append(key)
        _STATS["invalidations"] += len(deleted)
    return {"deleted": deleted, "count": len(deleted)}


def cache_revision(key):
    with _LOCK:
        return int(_REVISIONS.get(key) or 0)


def cache_begin_load(key, revision):
    event = None
    owner = False
    with _LOCK:
        current = _FLIGHT.get(key)
        if current is None:
            event = threading.Event()
            _FLIGHT[key] = {"event": event, "revision": int(revision or 0), "waiters": 0}
            owner = True
        else:
            current["waiters"] += 1
            _STATS["singleflight_waiters"] += 1
            event = current["event"]
    if not owner:
        event.wait(timeout=5)
    return {"owner": owner, "revision": int(revision or 0)}


def cache_end_load(key):
    with _LOCK:
        current = _FLIGHT.pop(key, None)
        if current:
            current["event"].set()
            _STATS["singleflight_waiters"] = max(0, _STATS["singleflight_waiters"] - int(current.get("waiters") or 0))


def cache_stats():
    cfg = cache_runtime_config()
    with _LOCK:
        hits = _STATS["hits"]
        misses = _STATS["misses"]
        total = hits + misses
        return {
            "enabled": cfg["enabled"],
            "entries": len(_STORE),
            "memory_bytes": _STATS["memory_bytes"],
            "memory_limit_bytes": cfg["l1_max_memory_mb"] * 1024 * 1024,
            "hits": hits,
            "misses": misses,
            "hit_ratio": (hits / total) if total else 0.0,
            "evictions": _STATS["evictions"],
            "invalidations": _STATS["invalidations"],
            "stale_write_rejections": _STATS["stale_write_rejections"],
            "singleflight_waiters": _STATS["singleflight_waiters"],
            "tags": len(_TAGS),
            "layer": "l1",
        }


def cache_entries_snapshot(limit=50):
    rows = []
    with _LOCK:
        for key, entry in list(_STORE.items())[: max(1, min(int(limit or 50), 200))]:
            rows.append({
                "kind": entry.get("kind"),
                "revision": entry.get("revision"),
                "expires_at": entry.get("expires_at"),
                "tags": list(entry.get("tags") or ()),
                "negative": bool(entry.get("negative")),
            })
    return rows


from resolver.application.ports.cache import bind_cache

bind_cache(
    cache_get=cache_get,
    cache_set=cache_set,
    cache_delete=cache_delete,
    cache_invalidate_tags=cache_invalidate_tags,
    cache_stats=cache_stats,
    cache_clear_scope=cache_clear_scope,
    cache_revision=cache_revision,
    cache_begin_load=cache_begin_load,
    cache_end_load=cache_end_load,
    cache_memory_reset=cache_memory_reset,
)
