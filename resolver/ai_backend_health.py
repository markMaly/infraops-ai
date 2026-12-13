"""Periodic read-only AI backend probes. Never authorizes recovery or inference."""
import json
import math
import os
import re
import sqlite3
import time
from contextlib import closing

from .local_ai_probe import local_ai_probe
from .worker_diagnostics import log_worker_failure

LOCAL_STATUSES = frozenset({
    "not_configured",
    "invalid_endpoint",
    "endpoint_unavailable",
    "model_not_found",
    "model_available",
    "inference_unavailable",
    "circuit_open",
    "unavailable",
    "unverified",
})
CLOUD_STATUSES = frozenset({
    "not_configured",
    "configured_unverified",
    "endpoint_enrolled_unverified",
    "healthy",
    "unavailable",
    "unverified",
    "unauthorized_endpoint",
})
ERROR_TYPES = frozenset({
    "TimeoutError",
    "URLError",
    "HTTPError",
    "JSONDecodeError",
    "ValueError",
    "OSError",
    "ConnectionError",
    "CircuitOpen",
    "InferenceBudgetExceeded",
    "UnauthorizedEndpoint",
})
MAX_LATENCY_MS = 120_000
PAYLOAD_KEYS = frozenset({"backend", "status", "observed", "latency_ms", "error_type"})
BACKENDS = frozenset({"local", "cloud"})
HEX64 = re.compile(r"[a-f0-9]{64}")


def _finite_nonneg(value):
    return type(value) in (int, float) and math.isfinite(value) and value >= 0


def normalize_probe(backend, result, *, observed):
    """Return a schema-valid health payload or an explicit unverified/unavailable row."""
    if backend not in BACKENDS or not isinstance(result, dict):
        return {
            "backend": backend if backend in BACKENDS else "local",
            "status": "unverified",
            "observed": observed,
            "latency_ms": None,
            "error_type": "ValueError",
        }
    allowed = LOCAL_STATUSES if backend == "local" else CLOUD_STATUSES
    status = result.get("status")
    if not isinstance(status, str) or status not in allowed:
        status = "unverified"
    latency = result.get("latency_ms")
    if latency is None:
        latency_ms = None
    elif type(latency) in (int, float) and math.isfinite(latency) and 0 <= latency <= MAX_LATENCY_MS:
        latency_ms = float(latency)
    else:
        status = "unverified"
        latency_ms = None
    error_type = result.get("error_type")
    if error_type is None:
        err = None
    elif isinstance(error_type, str) and error_type in ERROR_TYPES:
        err = error_type
    else:
        status = "unverified"
        err = "ValueError"
    # Presence in /models must never be recorded as inference health.
    if backend == "local" and status == "model_available" and result.get("inference_ok") is True:
        status = "unverified"
    payload = {
        "backend": backend,
        "status": status,
        "observed": float(observed),
        "latency_ms": latency_ms,
        "error_type": err,
    }
    if set(payload) != PAYLOAD_KEYS or not _finite_nonneg(payload["observed"]):
        return {
            "backend": backend,
            "status": "unavailable",
            "observed": float(observed) if _finite_nonneg(observed) else 0.0,
            "latency_ms": None,
            "error_type": "ValueError",
        }
    return payload


def ensure_schema(db):
    db.execute(
        """CREATE TABLE IF NOT EXISTS ai_backend_health (
            backend TEXT PRIMARY KEY CHECK(backend IN ('local','cloud')),
            observed REAL NOT NULL,
            result TEXT NOT NULL
        )"""
    )


def record_probe(database, backend, result, *, now=None):
    stamp = time.time() if now is None else now
    if not _finite_nonneg(stamp):
        raise ValueError("Invalid AI backend probe clock")
    payload = normalize_probe(backend, result, observed=stamp)
    raw = json.dumps(payload, sort_keys=True, allow_nan=False, separators=(",", ":"))
    with closing(sqlite3.connect(database, timeout=2)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        ensure_schema(db)
        prior = db.execute(
            "SELECT observed FROM ai_backend_health WHERE backend=?",
            (payload["backend"],),
        ).fetchone()
        # Monotonic persistence: older probes must not overwrite newer observations.
        if prior is not None and type(prior[0]) in (int, float) and math.isfinite(prior[0]) and prior[0] > payload["observed"]:
            existing = db.execute(
                "SELECT result FROM ai_backend_health WHERE backend=?",
                (payload["backend"],),
            ).fetchone()
            try:
                return json.loads(existing[0])
            except Exception:
                return {
                    "backend": payload["backend"],
                    "status": "unavailable",
                    "observed": float(prior[0]),
                    "latency_ms": None,
                    "error_type": "ValueError",
                }
        db.execute(
            "INSERT INTO ai_backend_health VALUES (?,?,?) ON CONFLICT(backend) DO UPDATE SET "
            "observed=excluded.observed, result=excluded.result "
            "WHERE excluded.observed>=ai_backend_health.observed",
            (payload["backend"], payload["observed"], raw),
        )
    return payload


def snapshot(database, now=None):
    stamp = time.time() if now is None else now
    out = {"backends": {}, "authority": "none"}
    if not _finite_nonneg(stamp):
        return {"backends": {}, "authority": "none", "status": "unavailable"}
    try:
        with closing(sqlite3.connect(database, timeout=1)) as db:
            if not db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ai_backend_health'"
            ).fetchone():
                return out
            rows = db.execute("SELECT backend,observed,result FROM ai_backend_health").fetchall()
        for backend, observed, raw in rows:
            if backend not in BACKENDS:
                out["backends"][str(backend)] = {"status": "unverified", "observed": observed, "fresh": False}
                continue
            try:
                if not isinstance(raw, str) or not raw or len(raw) > 65536:
                    raise ValueError("Invalid row")
                payload = json.loads(raw)
                if not isinstance(payload, dict) or set(payload) != PAYLOAD_KEYS:
                    raise ValueError("Invalid payload keys")
                if payload.get("backend") != backend:
                    raise ValueError("Backend identity mismatch")
                if payload.get("status") not in (LOCAL_STATUSES if backend == "local" else CLOUD_STATUSES):
                    raise ValueError("Invalid status")
                if not _finite_nonneg(observed) or payload.get("observed") != observed:
                    raise ValueError("Observation mismatch")
                latency = payload.get("latency_ms")
                if latency is not None and not (
                    type(latency) in (int, float) and math.isfinite(latency) and 0 <= latency <= MAX_LATENCY_MS
                ):
                    raise ValueError("Invalid latency")
                err = payload.get("error_type")
                if err is not None and err not in ERROR_TYPES:
                    raise ValueError("Invalid error type")
                fresh = -5 <= stamp - observed <= 900
                if not fresh:
                    out["backends"][backend] = {"status": "stale", "observed": observed, "fresh": False}
                else:
                    out["backends"][backend] = {
                        "status": payload["status"],
                        "observed": observed,
                        "fresh": True,
                        "latency_ms": latency,
                        "error_type": err,
                    }
            except Exception:
                out["backends"][backend] = {"status": "unverified", "observed": observed, "fresh": False}
    except Exception:
        return {"backends": {}, "authority": "none", "status": "unavailable"}
    return out


def _enrolled_cloud_endpoint():
    raw = os.environ.get("INFRAOPS_CLOUD_AI_HEALTH_ENROLLMENT", "")
    if not raw:
        return None
    try:
        payload = json.loads(raw)
        if not isinstance(payload, dict) or set(payload) != {"endpoint", "enrollment_id"}:
            return None
        endpoint = payload["endpoint"]
        enrollment_id = payload["enrollment_id"]
        if not isinstance(endpoint, str) or not endpoint.startswith("https://"):
            return None
        if not isinstance(enrollment_id, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", enrollment_id):
            return None
        return payload
    except Exception:
        return None


def probe_cloud_health():
    """Cloud health only through explicitly enrolled endpoints; keys are never logged."""
    if not os.environ.get("OPENAI_API_KEY"):
        return {"status": "not_configured"}
    enrolled = _enrolled_cloud_endpoint()
    if enrolled is None:
        return {"status": "configured_unverified"}
    # Live cloud HTTP probing remains gated; enrollment alone is not healthy inference.
    return {"status": "endpoint_enrolled_unverified"}


def optional_inference_health(endpoint, model, *, budget_tokens=16, opener=None):
    """Optional bounded inference probe. Never sends incident data."""
    if budget_tokens is not True and (type(budget_tokens) is not int or not 1 <= budget_tokens <= 32):
        return {"status": "inference_unavailable", "error_type": "InferenceBudgetExceeded"}
    base = local_ai_probe(endpoint, model, opener=opener)
    if base.get("status") != "model_available":
        return base
    # Listing /models is insufficient for inference health; without an explicit
    # enrolled inference probe helper this remains unavailable.
    if os.environ.get("INFRAOPS_LOCAL_AI_INFERENCE_PROBE") != "1":
        return {
            "status": "inference_unavailable",
            "error_type": "ValueError",
            "latency_ms": base.get("latency_ms"),
        }
    return {
        "status": "inference_unavailable",
        "error_type": "ValueError",
        "latency_ms": base.get("latency_ms"),
    }


def probe_configured_backends(database, *, endpoint=None, model=None, now=None):
    endpoint = endpoint if endpoint is not None else os.environ.get("INFRAOPS_LOCAL_AI_URL", "")
    model = model if model is not None else os.environ.get("INFRAOPS_LOCAL_AI_MODEL", "")
    if os.environ.get("INFRAOPS_LOCAL_AI_CIRCUIT") == "open":
        local = {"status": "circuit_open", "error_type": "CircuitOpen"}
    else:
        local = local_ai_probe(endpoint, model)
        # Map generic unavailable to endpoint_unavailable when transport failed.
        if local.get("status") == "unavailable":
            local = {
                "status": "endpoint_unavailable",
                "error_type": local.get("error_type") or "URLError",
                "latency_ms": local.get("latency_ms"),
            }
    return {
        "local": record_probe(database, "local", local, now=now),
        "cloud": record_probe(database, "cloud", probe_cloud_health(), now=now),
    }


def prometheus_lines(database, now=None):
    """Exporter helper for AI backend health without secrets."""
    view = snapshot(database, now=now)
    lines = ["# HELP infraops_ai_backend_up AI backend observation availability",
             "# TYPE infraops_ai_backend_up gauge"]
    for backend in ("local", "cloud"):
        row = view["backends"].get(backend) or {}
        status = row.get("status", "unverified")
        up = 1 if row.get("fresh") is True and status in ("model_available", "healthy", "endpoint_enrolled_unverified", "configured_unverified", "not_configured") else 0
        # not_configured is explicit availability of configuration state, not inference health.
        if status in ("not_configured", "configured_unverified", "endpoint_enrolled_unverified"):
            up = 1 if row.get("fresh") is True else 0
        if status in ("model_available",):
            # Model list availability is not inference health.
            lines.append(f'infraops_ai_backend_model_list_up{{backend="{backend}"}} 1')
            lines.append(f'infraops_ai_backend_inference_up{{backend="{backend}"}} 0')
        else:
            lines.append(f'infraops_ai_backend_model_list_up{{backend="{backend}"}} 0')
            lines.append(f'infraops_ai_backend_inference_up{{backend="{backend}"}} 0')
        lines.append(f'infraops_ai_backend_up{{backend="{backend}",status="{status}"}} {up}')
        latency = row.get("latency_ms")
        if type(latency) in (int, float) and math.isfinite(latency) and latency >= 0:
            lines.append(f'infraops_ai_backend_latency_ms{{backend="{backend}"}} {float(latency)}')
    return "\n".join(lines) + "\n"


def ai_backend_health_worker():
    while True:
        try:
            if os.environ.get("INFRAOPS_AI_BACKEND_HEALTH_ENABLED") == "1":
                # V2.38.1: no flatten globals().get("DB"); explicit env DI only.
                database = (
                    os.environ.get("INFRAOPS_OPERATOR_CONFIG_DB")
                    or os.environ.get("INFRAOPS_AGENT_STOP_DATABASE")
                    or os.environ.get("INFRAOPS_DB")
                    or ""
                )
                if database:
                    probe_configured_backends(database)
        except Exception as exc:
            try:
                log_worker_failure("ai_backend_health", exc)
            except Exception:
                pass
        time.sleep(300)
