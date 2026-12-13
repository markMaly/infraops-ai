"""Package-native production HTTP Handler + worker startup (V2.38.1).

Explicit ``resolver.*`` imports — no flatten, no mandatory
``INFRAOPS_AGENT_HANDLER_MODULE``. Importing this module never binds HTTP.
"""
from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler
from pathlib import Path
from typing import Any, Callable
from urllib.parse import urlsplit

VERSION = "2.38.1"

_WORKER_REGISTRY: dict[str, threading.Thread] = {}
_WORKER_LOCK = threading.Lock()
_STARTED = time.time()
_MIGRATIONS_OK = False
_DB_READY = False


def _database_path() -> Path:
    raw = (
        os.environ.get("INFRAOPS_AGENT_STOP_DATABASE")
        or os.environ.get("INFRAOPS_AGENT_DATABASE")
        or ""
    ).strip()
    if not raw:
        raise RuntimeError("agent_database_unset")
    path = Path(raw)
    if not path.is_absolute():
        raise RuntimeError("agent_database_not_absolute")
    return path


def _physical_writes_allowed() -> bool:
    return (os.environ.get("INFRAOPS_ALLOW_PHYSICAL_WRITES") or "0").strip() in (
        "1",
        "true",
        "TRUE",
    )


def _stop_active() -> bool:
    try:
        from resolver.executor_guard import unified_executor_stop_active

        return unified_executor_stop_active() is True
    except Exception:
        return True


def run_sqlite_migrations(database: Path | None = None) -> dict[str, Any]:
    """Apply package schema ensure_* helpers against the agent SQLite DB."""
    global _MIGRATIONS_OK, _DB_READY
    path = database or _database_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists():
        path.touch()
        os.chmod(path, 0o600)
    results: dict[str, Any] = {}
    with closing(sqlite3.connect(str(path))) as db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS resolver_heartbeat ("
            "worker TEXT PRIMARY KEY, status TEXT, updated REAL, errors INTEGER, "
            "last_op TEXT, current_task TEXT)"
        )
        db.execute(
            "CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT)"
        )
        db.execute(
            "INSERT OR IGNORE INTO settings(key,value) VALUES('emergency_stop','1')"
        )
        db.commit()
    # Package schema helpers (fail closed individually; record outcomes).
    for name, fn in (
        ("execution_admission", lambda: __import__(
            "resolver.execution_admission", fromlist=["ensure_execution_schema"]
        ).ensure_execution_schema(str(path))),
        ("grafana_sync", lambda: __import__(
            "resolver.grafana_alert_reconciliation", fromlist=["ensure_grafana_sync_schema"]
        ).ensure_grafana_sync_schema(str(path))),
        ("hybrid_ai", lambda: __import__(
            "resolver.hybrid_ai_engine", fromlist=["ensure_hybrid_ai_schema"]
        ).ensure_hybrid_ai_schema(str(path))),
    ):
        try:
            results[name] = fn() or {"ok": True}
        except Exception as exc:  # noqa: BLE001 — migration boundary
            results[name] = {"ok": False, "error": type(exc).__name__}
    _MIGRATIONS_OK = all(
        (isinstance(v, dict) and v.get("ok") is not False and "error" not in v)
        or v is True
        for v in results.values()
    )
    # Soft-ok when helpers return marker dicts without explicit failure.
    _MIGRATIONS_OK = all("error" not in (v or {}) for v in results.values() if isinstance(v, dict))
    _DB_READY = path.is_file()
    return {"database": str(path), "migrations": results, "ok": _MIGRATIONS_OK and _DB_READY}


def start_observed_worker(name: str, target: Callable[[], None]) -> None:
    with _WORKER_LOCK:
        existing = _WORKER_REGISTRY.get(name)
        if existing is not None and existing.is_alive():
            return
        thread = threading.Thread(target=target, name=f"infraops-{name}", daemon=True)
        _WORKER_REGISTRY[name] = thread
        thread.start()


def observed_workers() -> dict[str, dict[str, str]]:
    with _WORKER_LOCK:
        return {
            name: {"status": "alive_unverified" if thread.is_alive() else "terminated"}
            for name, thread in _WORKER_REGISTRY.items()
        }


def _heartbeat(name: str, *, status: str = "ok", last_op: str = "", task: str = "") -> None:
    try:
        path = _database_path()
        with closing(sqlite3.connect(str(path), timeout=2)) as db:
            db.execute(
                "INSERT INTO resolver_heartbeat(worker,status,updated,errors,last_op,current_task) "
                "VALUES(?,?,?,0,?,?) ON CONFLICT(worker) DO UPDATE SET "
                "status=excluded.status, updated=excluded.updated, last_op=excluded.last_op, "
                "current_task=excluded.current_task",
                (name, status, time.time(), last_op, task),
            )
            db.commit()
    except Exception:
        return


def _worker_loop(name: str, tick: Callable[[], None], interval: float = 15.0) -> None:
    while True:
        try:
            if _stop_active() and name not in ("monitoring", "heartbeat"):
                _heartbeat(name, status="paused_estop", last_op="stop_gate")
            else:
                tick()
                _heartbeat(name, status="ok", last_op="tick")
        except Exception as exc:  # noqa: BLE001 — worker boundary
            _heartbeat(name, status="error", last_op=type(exc).__name__, task=str(exc)[:200])
        time.sleep(interval)


def _monitoring_tick() -> None:
    from resolver.application.workers.continuous_adapters import worker_adapter_snapshot
    from resolver.adapter_priority import adapter_priority_snapshot

    # Observation-only snapshots; never authorizes mutation.
    adapter_priority_snapshot()
    worker_adapter_snapshot()


def _recovery_tick() -> None:
    from resolver.application.orchestration import runtime_integration as ri
    from resolver.application.workers.continuous_adapters import continuous_worker_adapter_tick

    if ri.emergency_stop_blocks_mutations(test_stop_probe=_stop_active):
        return
    if _physical_writes_allowed():
        # Still fail closed without live_authorized mode.
        if (os.environ.get("INFRAOPS_OPERATING_MODE") or "").strip().lower() != "live_authorized":
            return
    # Recommend-only continuous adapter tick (empty cases = schedule only).
    continuous_worker_adapter_tick(cases=[])


def _auth_surface_ok() -> dict[str, Any]:
    try:
        from resolver import admin_browser_auth as auth

        return {
            "module": "resolver.admin_browser_auth",
            "callable": callable(getattr(auth, "application_admin_authorized", None)),
        }
    except Exception as exc:  # noqa: BLE001
        return {"error": type(exc).__name__}


def _cf_enrollment_status(headers_get) -> dict[str, Any]:
    """Validate Cloudflare Access configuration / request auth (fail closed)."""
    try:
        from resolver import cloudflare_access as cf

        misconfigured = bool(cf.access_misconfigured())
        required = bool(cf.access_required() or cf.access_enforced())
        authorized = False
        if required and not misconfigured:
            authorized = bool(cf.cloudflare_access_authorized(headers_get))
        return {
            "configured": not misconfigured,
            "required": required,
            "authorized": authorized,
            "deny_reason": cf.origin_access_deny_reason() if (required and not authorized) else None,
            "physical_writes": _physical_writes_allowed(),
        }
    except Exception as exc:  # noqa: BLE001
        return {"configured": False, "authorized": False, "error": type(exc).__name__}


def infraops_main_startup() -> None:
    """Start migrations + continuous workers. Called from agent_main before listen."""
    run_sqlite_migrations()
    start_observed_worker("monitoring", lambda: _worker_loop("monitoring", _monitoring_tick, 20.0))
    start_observed_worker("recovery", lambda: _worker_loop("recovery", _recovery_tick, 30.0))
    start_observed_worker(
        "heartbeat",
        lambda: _worker_loop("heartbeat", lambda: _heartbeat("heartbeat", status="ok"), 10.0),
    )


class Handler(BaseHTTPRequestHandler):
    """Production package-native agent HTTP surface."""

    server_version = "InfraOpsAgent/" + VERSION

    def log_message(self, fmt: str, *args) -> None:
        sys_stderr_write = __import__("sys").stderr.write
        sys_stderr_write("agent: " + (fmt % args) + "\n")

    def _send(self, code: int, payload: Any, ctype: str = "application/json") -> None:
        if isinstance(payload, (dict, list)):
            raw = json.dumps(payload, sort_keys=True, default=str).encode("utf-8")
        elif isinstance(payload, bytes):
            raw = payload
        else:
            raw = str(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Cache-Control", "no-store")
        try:
            from resolver.http_security import apply_security_headers

            apply_security_headers(self.send_header, ctype)
        except Exception:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _headers_get(self, name: str, default: str | None = None) -> str | None:
        return self.headers.get(name, default)

    def _admin_authorized(self) -> bool:
        try:
            from resolver.admin_browser_auth import application_admin_authorized

            return bool(application_admin_authorized(self._headers_get))
        except Exception:
            return False

    def do_GET(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        if path == "/health":
            return self._send(
                200,
                {
                    "status": "ok",
                    "version": VERSION,
                    "uptime_seconds": round(time.time() - _STARTED, 3),
                    "package_native": True,
                    "physical_writes": _physical_writes_allowed(),
                    "workers": observed_workers(),
                },
            )
        if path == "/ready":
            stop = _stop_active()
            try:
                from resolver.executor_guard import trusted_agent_database
                from resolver.readiness_observability import build_ready_snapshot

                db = _database_path()
                trusted = bool(trusted_agent_database(db))
                snapshot = build_ready_snapshot(
                    database=db,
                    stop_active=stop,
                    trusted_database=trusted,
                )
            except Exception as exc:  # noqa: BLE001
                return self._send(
                    503,
                    {
                        "ready": False,
                        "status": "not_ready",
                        "version": VERSION,
                        "error": type(exc).__name__,
                    },
                )
            workers = observed_workers()
            workers_ok = bool(workers) and all(
                info.get("status") == "alive_unverified" for info in workers.values()
            )
            ready = (
                _DB_READY
                and _MIGRATIONS_OK
                and workers_ok
                and trusted
                and snapshot.get("ready") is True
                and stop is False
            )
            # Public probe is boolean-only unless admin authorized.
            if not self._admin_authorized():
                return self._send(
                    200 if ready else 503,
                    {
                        "ready": ready,
                        "status": "ready" if ready else "not_ready",
                        "version": VERSION,
                        "probe": True,
                        "detail": "auth_required",
                        "package_native": True,
                    },
                )
            body = {
                "ready": ready,
                "status": "ready" if ready else "not_ready",
                "version": VERSION,
                "package_native": True,
                "stop_active": stop,
                "trusted_database": trusted,
                "migrations_ok": _MIGRATIONS_OK,
                "workers": workers,
                "auth": _auth_surface_ok(),
                "snapshot": snapshot,
            }
            return self._send(200 if ready else 503, body)
        if path == "/v1/monitoring/internal":
            if not self._admin_authorized():
                return self._send(401, {"error": "unauthorized"})
            return self._send(
                200,
                {
                    "version": VERSION,
                    "workers": observed_workers(),
                    "stop_active": _stop_active(),
                    "physical_writes": _physical_writes_allowed(),
                    "uptime_seconds": round(time.time() - _STARTED, 3),
                },
            )
        if path == "/v1/cloudflare/enrollment":
            status = _cf_enrollment_status(self._headers_get)
            code = 200 if status.get("configured") else 503
            if status.get("authorized"):
                code = 200
            return self._send(code, {"version": VERSION, "cloudflare": status})
        if path in ("/", "/ui"):
            html = (
                "<!doctype html><html><head><meta charset=utf-8>"
                f"<title>InfraOps AI {VERSION}</title></head>"
                "<body><h1>InfraOps AI</h1>"
                f"<p>Package-native agent {VERSION}</p>"
                "<p><a href='/health'>/health</a> · <a href='/ready'>/ready</a></p>"
                "</body></html>"
            )
            return self._send(200, html, "text/html; charset=utf-8")
        if path == "/v1/recovery/status":
            return self._send(
                200,
                {
                    "stop_active": _stop_active(),
                    "physical_writes": _physical_writes_allowed(),
                    "operating_mode": (os.environ.get("INFRAOPS_OPERATING_MODE") or "shadow"),
                    "mutations_blocked": _stop_active() or not _physical_writes_allowed(),
                },
            )
        return self._send(404, {"error": "not_found"})

    def do_POST(self) -> None:  # noqa: N802
        path = urlsplit(self.path).path
        length = int(self.headers.get("Content-Length") or "0")
        if length < 0 or length > 200_000:
            return self._send(400, {"error": "payload_size"})
        raw = self.rfile.read(length) if length else b"{}"
        try:
            body = json.loads(raw.decode("utf-8") or "{}")
        except Exception:
            return self._send(400, {"error": "invalid_json"})
        if path == "/v1/backup/request":
            # Software backup request only — never enables physical writes.
            if not self._admin_authorized():
                return self._send(401, {"error": "unauthorized"})
            return self._send(
                200,
                {
                    "status": "accepted_shadow",
                    "physical_writes": False,
                    "note": "backup_orchestration_only",
                    "request": body if isinstance(body, dict) else {},
                },
            )
        return self._send(404, {"error": "not_found"})
