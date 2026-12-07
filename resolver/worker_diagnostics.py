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
