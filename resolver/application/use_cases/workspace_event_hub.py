"""Shared SSE notification hub. Idle clients do not drain SQLite projections."""
import threading
import time

from resolver.application.ports.cache import cache_port_metric_set as cache_metric_set

_WORKSPACE_EVENT_HUB_LOCK = threading.RLock()
_WORKSPACE_EVENT_HUB_CONDITION = threading.Condition(_WORKSPACE_EVENT_HUB_LOCK)
_WORKSPACE_EVENT_HUB_CLIENTS = 0
_WORKSPACE_EVENT_HUB_LAST_SEQUENCE = 0
_WORKSPACE_EVENT_HUB_MAX_CLIENTS = 200
_WORKSPACE_EVENT_HUB_QUEUE_LIMIT = 64


def workspace_event_hub_notify(sequence=None):
    global _WORKSPACE_EVENT_HUB_LAST_SEQUENCE
    with _WORKSPACE_EVENT_HUB_CONDITION:
        if sequence is not None:
            _WORKSPACE_EVENT_HUB_LAST_SEQUENCE = max(_WORKSPACE_EVENT_HUB_LAST_SEQUENCE, int(sequence))
        _WORKSPACE_EVENT_HUB_CONDITION.notify_all()
    return {"cursor": _WORKSPACE_EVENT_HUB_LAST_SEQUENCE, "clients": _WORKSPACE_EVENT_HUB_CLIENTS}


def workspace_event_hub_subscribe():
    global _WORKSPACE_EVENT_HUB_CLIENTS
    with _WORKSPACE_EVENT_HUB_CONDITION:
        if _WORKSPACE_EVENT_HUB_CLIENTS >= _WORKSPACE_EVENT_HUB_MAX_CLIENTS:
            return {"accepted": False, "reason": "too_many_clients"}
        _WORKSPACE_EVENT_HUB_CLIENTS += 1
        cache_metric_set("sse_connected_clients", _WORKSPACE_EVENT_HUB_CLIENTS)
        return {"accepted": True, "clients": _WORKSPACE_EVENT_HUB_CLIENTS, "cursor": _WORKSPACE_EVENT_HUB_LAST_SEQUENCE}


def workspace_event_hub_unsubscribe():
    global _WORKSPACE_EVENT_HUB_CLIENTS
    with _WORKSPACE_EVENT_HUB_CONDITION:
        _WORKSPACE_EVENT_HUB_CLIENTS = max(0, _WORKSPACE_EVENT_HUB_CLIENTS - 1)
        cache_metric_set("sse_connected_clients", _WORKSPACE_EVENT_HUB_CLIENTS)
        return {"clients": _WORKSPACE_EVENT_HUB_CLIENTS}


def workspace_event_hub_wait(last_seen, timeout=1.0):
    deadline = time.time() + max(0.05, float(timeout))
    with _WORKSPACE_EVENT_HUB_CONDITION:
        while _WORKSPACE_EVENT_HUB_LAST_SEQUENCE <= int(last_seen or 0) and time.time() < deadline:
            remaining = deadline - time.time()
            if remaining <= 0:
                break
            _WORKSPACE_EVENT_HUB_CONDITION.wait(timeout=remaining)
        return {"cursor": _WORKSPACE_EVENT_HUB_LAST_SEQUENCE, "changed": _WORKSPACE_EVENT_HUB_LAST_SEQUENCE > int(last_seen or 0)}


def workspace_event_hub_snapshot():
    with _WORKSPACE_EVENT_HUB_LOCK:
        return {
            "clients": _WORKSPACE_EVENT_HUB_CLIENTS,
            "cursor": _WORKSPACE_EVENT_HUB_LAST_SEQUENCE,
            "queue_limit": _WORKSPACE_EVENT_HUB_QUEUE_LIMIT,
            "max_clients": _WORKSPACE_EVENT_HUB_MAX_CLIENTS,
        }
