"""AUD-026: sanitized structured worker diagnostics."""


import json
import os
import time
import traceback
import threading

_WORKER_FAILURES = {}
_WORKER_FAILURE_LOCK = threading.Lock()

_SENSITIVE = ("password", "token", "authorization", "api_key", "secret", "credential", "cookie")


def sanitize_fields(fields):
    out = {}
    for key, value in (fields or {}).items():
        lowered = str(key).lower()
        if any(s in lowered for s in _SENSITIVE):
            continue
        if isinstance(value, (str, int, float, bool)) or value is None:
            out[key] = value
        else:
            out[key] = type(value).__name__
    return out


def log_worker_failure(worker, exc, **fields):
    payload = sanitize_fields({
        "worker": worker,
        "error_category": type(exc).__name__,
        "degraded": True,
        **{k: v for k,v in fields.items() if k in ("generation","attempt","count") and type(v) is int},
    })
    # Do not log exception messages, source text, locals or full filesystem paths.
    payload["observed"] = time.time()
    payload["frames"] = [
        {"file": os.path.basename(frame.filename), "function": frame.name, "line": frame.lineno}
        for frame in traceback.extract_tb(exc.__traceback__)[-8:]
    ]
    with _WORKER_FAILURE_LOCK:
        previous = _WORKER_FAILURES.get(worker, {})
        _WORKER_FAILURES[worker] = {"count": previous.get("count", 0) + 1,
                                    "last_failure": payload["observed"],
                                    "error_category": payload["error_category"]}
    print(json.dumps(payload, sort_keys=True), flush=True)


def worker_failure_snapshot():
    with _WORKER_FAILURE_LOCK:
        return {name: dict(value) for name, value in _WORKER_FAILURES.items()}


def worker_monitoring_metrics(health, failures):
    """Fixed-cardinality metrics: no exception strings, secrets or device labels."""
    import re
    import math
    lines=["# TYPE infraops_worker_responsive gauge","# TYPE infraops_worker_failures_total counter"]
    for name in sorted(set(health)|set(failures)):
        if not isinstance(name,str) or not re.fullmatch(r"[a-z][a-z0-9_]{0,63}",name):
            continue
        row=health.get(name,{})
        supervision=row.get("supervision",{})
        healthy=row.get("status") in ("ok","running") and supervision.get("status")=="responsive"
        lines.append('infraops_worker_responsive{worker="'+name+'"} '+str(int(healthy)))
        count=failures.get(name,{}).get("count",0)
        if type(count) is int and count>=0:
            lines.append('infraops_worker_failures_total{worker="'+name+'"} '+str(count))
    return "\n".join(lines)+"\n"
