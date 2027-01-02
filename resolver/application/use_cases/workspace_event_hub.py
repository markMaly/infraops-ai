"""Shared SSE notification hub. Idle clients do not drain SQLite projections."""
import threading
import time

from resolver.application.ports.cache import cache_port_metric_set as cache_metric_set

_LOCK = threading.RLock()
_CONDITION = threading.Condition(_LOCK)
_CLIENTS = 0
_LAST_SEQUENCE = 0
_MAX_CLIENTS = 200
_QUEUE_LIMIT = 64


def workspace_event_hub_notify(sequence=None):
    global _LAST_SEQUENCE
    with _CONDITION:
        if sequence is not None:
            _LAST_SEQUENCE = max(_LAST_SEQUENCE, int(sequence))
        _CONDITION.notify_all()
    return {"cursor": _LAST_SEQUENCE, "clients": _CLIENTS}


def workspace_event_hub_subscribe():
    global _CLIENTS
    with _CONDITION:
        if _CLIENTS >= _MAX_CLIENTS:
            return {"accepted": False, "reason": "too_many_clients"}
        _CLIENTS += 1
        cache_metric_set("sse_connected_clients", _CLIENTS)
        return {"accepted": True, "clients": _CLIENTS, "cursor": _LAST_SEQUENCE}


def workspace_event_hub_unsubscribe():
    global _CLIENTS
    with _CONDITION:
        _CLIENTS = max(0, _CLIENTS - 1)
        cache_metric_set("sse_connected_clients", _CLIENTS)
        return {"clients": _CLIENTS}


def workspace_event_hub_wait(last_seen, timeout=1.0):
    deadline = time.time() + max(0.05, float(timeout))
    with _CONDITION:
        while _LAST_SEQUENCE <= int(last_seen or 0) and time.time() < deadline:
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            _CONDITION.wait(timeout=remaining)
        return {"cursor": _LAST_SEQUENCE, "changed": _LAST_SEQUENCE > int(last_seen or 0)}


def workspace_event_hub_snapshot():
    with _LOCK:
        return {
            "clients": _CLIENTS,
            "cursor": _LAST_SEQUENCE,
            "queue_limit": _QUEUE_LIMIT,
            "max_clients": _MAX_CLIENTS,
        }
