"""Periodic read-only AI backend probes. Never authorizes recovery or inference."""
import json
import os
import sqlite3
import time
from contextlib import closing

from .local_ai_probe import local_ai_probe
from .worker_diagnostics import log_worker_failure


def record_probe(database, backend, result, *, now=None):
    stamp = time.time() if now is None else now
    if backend not in ("local", "cloud") or not isinstance(result, dict):
        raise ValueError("Invalid AI backend probe")
    status = result.get("status")
    if not isinstance(status, str) or not status or len(status) > 64:
        raise ValueError("Invalid AI backend probe status")
    payload = {
        "backend": backend,
        "status": status,
        "observed": stamp,
        "latency_ms": result.get("latency_ms"),
        "error_type": result.get("error_type"),
    }
    with closing(sqlite3.connect(database, timeout=2)) as db, db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS ai_backend_health (
                backend TEXT PRIMARY KEY CHECK(backend IN ('local','cloud')),
                observed REAL NOT NULL,
                result TEXT NOT NULL
            )"""
        )
        db.execute(
            "INSERT OR REPLACE INTO ai_backend_health VALUES (?,?,?)",
            (backend, stamp, json.dumps(payload, sort_keys=True, allow_nan=False)),
        )
    return payload


def snapshot(database, now=None):
    stamp = time.time() if now is None else now
    out = {"backends": {}, "authority": "none"}
    try:
        with closing(sqlite3.connect(database, timeout=1)) as db:
            if not db.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ai_backend_health'"
            ).fetchone():
                return out
            rows = db.execute("SELECT backend,observed,result FROM ai_backend_health").fetchall()
        for backend, observed, raw in rows:
            if backend not in ("local", "cloud"):
                continue
            payload = json.loads(raw)
            fresh = type(observed) in (int, float) and -5 <= stamp - observed <= 900
            if not fresh or not isinstance(payload, dict):
                out["backends"][backend] = {"status": "stale", "observed": observed, "fresh": False}
            else:
                out["backends"][backend] = {
                    "status": payload.get("status", "unknown"),
                    "observed": observed,
                    "fresh": True,
                    "latency_ms": payload.get("latency_ms"),
                }
    except Exception:
        return {"backends": {}, "authority": "none", "status": "unavailable"}
    return out


def probe_configured_backends(database, *, endpoint=None, model=None, now=None):
    endpoint = endpoint if endpoint is not None else os.environ.get("INFRAOPS_LOCAL_AI_URL", "")
    model = model if model is not None else os.environ.get("INFRAOPS_LOCAL_AI_MODEL", "")
    local = local_ai_probe(endpoint, model)
    return {
        "local": record_probe(database, "local", local, now=now),
        # Cloud health remains configuration-only until an enrolled probe exists.
        "cloud": record_probe(
            database,
            "cloud",
            {"status": "configured_unverified" if os.environ.get("OPENAI_API_KEY") else "not_configured"},
            now=now,
        ),
    }


def ai_backend_health_worker():
    while True:
        try:
            if os.environ.get("INFRAOPS_AI_BACKEND_HEALTH_ENABLED") == "1":
                database = globals().get("DB") or os.environ.get("INFRAOPS_AGENT_STOP_DATABASE", "")
                if database:
                    probe_configured_backends(database)
        except Exception as exc:
            try:
                log_worker_failure("ai_backend_health", exc)
            except Exception:
                pass
        time.sleep(300)
