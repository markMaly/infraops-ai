"""Process-local bounded LRU cache with tags, revisions, and single-flight."""
import json
import threading
import time
from collections import OrderedDict

from resolver.application.services.cache_policy import cache_kind_allowed, cache_runtime_config

_WORKSPACE_CACHE_LOCK = threading.RLock()
_WORKSPACE_CACHE_STORE = OrderedDict()
_WORKSPACE_CACHE_TAGS = {}
_WORKSPACE_CACHE_REVISIONS = {}
_WORKSPACE_CACHE_FLIGHT = {}
_WORKSPACE_CACHE_STATS = {
    "hits": 0,
    "misses": 0,
    "evictions": 0,
    "invalidations": 0,
    "stale_write_rejections": 0,
    "memory_bytes": 0,
    "singleflight_waiters": 0,
}


def _workspace_cache_now():
    return time.time()


def _workspace_cache_size_of(value):
    try:
        return len(json.dumps(value, default=str, separators=(",", ":")))
    except Exception:
        return 0


def workspace_cache_memory_reset():
    with _WORKSPACE_CACHE_LOCK:
        _WORKSPACE_CACHE_STORE.clear()
        _WORKSPACE_CACHE_TAGS.clear()
        _WORKSPACE_CACHE_REVISIONS.clear()
        _WORKSPACE_CACHE_FLIGHT.clear()
        for key in list(_WORKSPACE_CACHE_STATS):
            _WORKSPACE_CACHE_STATS[key] = 0


def _workspace_cache_evict_if_needed(cfg):
    max_entries = cfg["l1_max_entries"]
    max_bytes = cfg["l1_max_memory_mb"] * 1024 * 1024
    while _WORKSPACE_CACHE_STORE and (len(_WORKSPACE_CACHE_STORE) > max_entries or _WORKSPACE_CACHE_STATS["memory_bytes"] > max_bytes):
        expired = None
        for key, entry in _WORKSPACE_CACHE_STORE.items():
            if entry["expires_at"] <= _workspace_cache_now():
                expired = key
                break
        victim = expired or next(iter(_WORKSPACE_CACHE_STORE))
        _workspace_cache_drop(victim, eviction=True)


def _workspace_cache_drop(key, eviction=False):
    entry = _WORKSPACE_CACHE_STORE.pop(key, None)
    if not entry:
        return
    _WORKSPACE_CACHE_STATS["memory_bytes"] = max(0, _WORKSPACE_CACHE_STATS["memory_bytes"] - int(entry.get("size") or 0))
    if eviction:
        _WORKSPACE_CACHE_STATS["evictions"] += 1
    for tag in entry.get("tags") or ():
        bucket = _WORKSPACE_CACHE_TAGS.get(tag)
        if bucket:
            bucket.discard(key)
            if not bucket:
                _WORKSPACE_CACHE_TAGS.pop(tag, None)


def workspace_cache_get(key, *, min_revision=None):
    cfg = cache_runtime_config()
    if not cfg["enabled"]:
        _WORKSPACE_CACHE_STATS["misses"] += 1
        return None
    with _WORKSPACE_CACHE_LOCK:
        entry = _WORKSPACE_CACHE_STORE.get(key)
        if not entry:
            _WORKSPACE_CACHE_STATS["misses"] += 1
            return None
        if entry["expires_at"] <= _workspace_cache_now():
            _workspace_cache_drop(key, eviction=True)
            _WORKSPACE_CACHE_STATS["misses"] += 1
            return None
        if min_revision is not None and int(entry.get("revision") or 0) < int(min_revision):
            _workspace_cache_drop(key)
            _WORKSPACE_CACHE_STATS["misses"] += 1
            return None
        _WORKSPACE_CACHE_STORE.move_to_end(key)
        entry["last_access"] = _workspace_cache_now()
        entry["access_count"] = int(entry.get("access_count") or 0) + 1
        _WORKSPACE_CACHE_STATS["hits"] += 1
        return {
            "value": entry["value"],
            "revision": entry.get("revision") or 0,
            "tags": list(entry.get("tags") or ()),
            "created_at": entry.get("created_at"),
            "expires_at": entry.get("expires_at"),
            "kind": entry.get("kind"),
            "freshness": "fresh",
        }


def workspace_cache_set(key, value, *, ttl_seconds, revision=0, tags=None, kind=None, negative=False):
    cfg = cache_runtime_config()
    if not cfg["enabled"]:
        return {"stored": False, "reason": "cache_disabled"}
    if kind and not cache_kind_allowed(kind):
        return {"stored": False, "reason": "non_cacheable"}
    size = _workspace_cache_size_of(value)
    if size > cfg["max_object_bytes"]:
        return {"stored": False, "reason": "object_too_large"}
    stamp = _workspace_cache_now()
    tags = tuple(sorted({str(tag) for tag in (tags or ()) if tag}))
    with _WORKSPACE_CACHE_LOCK:
        current_rev = int(_WORKSPACE_CACHE_REVISIONS.get(key) or 0)
        if int(revision or 0) < current_rev:
            _WORKSPACE_CACHE_STATS["stale_write_rejections"] += 1
            return {"stored": False, "reason": "stale_revision", "current_revision": current_rev}
        if key in _WORKSPACE_CACHE_STORE:
            _workspace_cache_drop(key)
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
        _WORKSPACE_CACHE_STORE[key] = entry
        _WORKSPACE_CACHE_STATS["memory_bytes"] += size
        _WORKSPACE_CACHE_REVISIONS[key] = max(current_rev, int(revision or 0))
        for tag in tags:
            _WORKSPACE_CACHE_TAGS.setdefault(tag, set()).add(key)
        _workspace_cache_evict_if_needed(cfg)
        return {"stored": True, "revision": entry["revision"], "expires_at": entry["expires_at"]}


def workspace_cache_get_many(keys, *, min_revision=None):
    found = {}
    for key in keys or ():
        hit = workspace_cache_get(key, min_revision=min_revision)
        if hit is not None:
            found[key] = hit
    return found


def workspace_cache_set_many(entries):
    stored = []
    for entry in entries or ():
        if not isinstance(entry, dict) or not entry.get("key"):
            continue
        result = workspace_cache_set(
            entry["key"],
            entry.get("value"),
            ttl_seconds=entry.get("ttl_seconds") or 5,
            revision=entry.get("revision") or 0,
            tags=entry.get("tags"),
            kind=entry.get("kind"),
            negative=entry.get("negative") is True,
        )
        stored.append({"key": entry["key"], **result})
    return {"stored": stored, "count": len(stored)}


def workspace_cache_delete(key):
    with _WORKSPACE_CACHE_LOCK:
        existed = key in _WORKSPACE_CACHE_STORE
        _workspace_cache_drop(key)
        _WORKSPACE_CACHE_REVISIONS[key] = int(_WORKSPACE_CACHE_REVISIONS.get(key) or 0) + 1
        if existed:
            _WORKSPACE_CACHE_STATS["invalidations"] += 1
        return {"deleted": existed, "revision": _WORKSPACE_CACHE_REVISIONS[key]}


def workspace_cache_invalidate_tags(tags):
    tags = [str(tag) for tag in (tags or ()) if tag]
    deleted = []
    with _WORKSPACE_CACHE_LOCK:
        keys = set()
        for tag in tags:
            keys.update(_WORKSPACE_CACHE_TAGS.get(tag) or ())
        for key in keys:
            _workspace_cache_drop(key)
            _WORKSPACE_CACHE_REVISIONS[key] = int(_WORKSPACE_CACHE_REVISIONS.get(key) or 0) + 1
            deleted.append(key)
        _WORKSPACE_CACHE_STATS["invalidations"] += len(deleted)
    return {"deleted": deleted, "count": len(deleted)}


def workspace_cache_clear_scope(*, environment=None, user_id=None):
    deleted = []
    with _WORKSPACE_CACHE_LOCK:
        for key in list(_WORKSPACE_CACHE_STORE):
            parts = key.split("|")
            env_ok = environment is None or (len(parts) > 4 and parts[4] == str(environment))
            user_ok = user_id is None or (len(parts) > 6 and parts[6] == str(user_id))
            if env_ok and user_ok:
                _workspace_cache_drop(key)
                deleted.append(key)
        _WORKSPACE_CACHE_STATS["invalidations"] += len(deleted)
    return {"deleted": deleted, "count": len(deleted)}


def workspace_cache_revision(key):
    with _WORKSPACE_CACHE_LOCK:
        return int(_WORKSPACE_CACHE_REVISIONS.get(key) or 0)


def workspace_cache_begin_load(key, revision):
    event = None
    owner = False
    with _WORKSPACE_CACHE_LOCK:
        current = _WORKSPACE_CACHE_FLIGHT.get(key)
        if current is None:
            event = threading.Event()
            _WORKSPACE_CACHE_FLIGHT[key] = {"event": event, "revision": int(revision or 0), "waiters": 0}
            owner = True
        else:
            current["waiters"] += 1
            _WORKSPACE_CACHE_STATS["singleflight_waiters"] += 1
            event = current["event"]
    if not owner:
        event.wait(timeout=5)
    return {"owner": owner, "revision": int(revision or 0)}


def workspace_cache_end_load(key):
    with _WORKSPACE_CACHE_LOCK:
        current = _WORKSPACE_CACHE_FLIGHT.pop(key, None)
        if current:
            current["event"].set()
            _WORKSPACE_CACHE_STATS["singleflight_waiters"] = max(0, _WORKSPACE_CACHE_STATS["singleflight_waiters"] - int(current.get("waiters") or 0))


def workspace_cache_stats():
    cfg = cache_runtime_config()
    with _WORKSPACE_CACHE_LOCK:
        hits = _WORKSPACE_CACHE_STATS["hits"]
        misses = _WORKSPACE_CACHE_STATS["misses"]
        total = hits + misses
        return {
            "enabled": cfg["enabled"],
            "entries": len(_WORKSPACE_CACHE_STORE),
            "memory_bytes": _WORKSPACE_CACHE_STATS["memory_bytes"],
            "memory_limit_bytes": cfg["l1_max_memory_mb"] * 1024 * 1024,
            "hits": hits,
            "misses": misses,
            "hit_ratio": (hits / total) if total else 0.0,
            "evictions": _WORKSPACE_CACHE_STATS["evictions"],
            "invalidations": _WORKSPACE_CACHE_STATS["invalidations"],
            "stale_write_rejections": _WORKSPACE_CACHE_STATS["stale_write_rejections"],
            "singleflight_waiters": _WORKSPACE_CACHE_STATS["singleflight_waiters"],
            "tags": len(_WORKSPACE_CACHE_TAGS),
            "layer": "l1",
        }


def workspace_cache_entries_snapshot(limit=50):
    rows = []
    with _WORKSPACE_CACHE_LOCK:
        for key, entry in list(_WORKSPACE_CACHE_STORE.items())[: max(1, min(int(limit or 50), 200))]:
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
    cache_get=workspace_cache_get,
    cache_get_many=workspace_cache_get_many,
    cache_set=workspace_cache_set,
    cache_set_many=workspace_cache_set_many,
    cache_delete=workspace_cache_delete,
    cache_invalidate_tags=workspace_cache_invalidate_tags,
    cache_stats=workspace_cache_stats,
    cache_clear_scope=workspace_cache_clear_scope,
    cache_revision=workspace_cache_revision,
    cache_begin_load=workspace_cache_begin_load,
    cache_end_load=workspace_cache_end_load,
    cache_memory_reset=workspace_cache_memory_reset,
)
