"""AUD-026: sanitized structured worker diagnostics."""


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
        **fields,
    })
    parts = [f"{k}={payload[k]}" for k in sorted(payload)]
    print(*parts, flush=True)
