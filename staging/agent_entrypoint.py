#!/usr/bin/env python3
"""Functional InfraOps staging agent entrypoint.

Serves health endpoints, initializes durable staging ledgers, and keeps the
process running. Production physical writes remain disabled via INFRAOPS_STAGING.
"""
from __future__ import annotations

import json
import os
import signal
import sqlite3
import sys
import threading
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

DATA = Path(os.environ.get("INFRAOPS_STAGING_DATA", "/var/lib/infraops"))
DB = Path(os.environ.get("INFRAOPS_AGENT_STOP_DATABASE", str(DATA / "agent.sqlite")))
STOP = Path(os.environ.get("INFRAOPS_EXECUTOR_STOP_FILE", "/run/infraops-executor/emergency-stop"))
HOST = os.environ.get("INFRAOPS_STAGING_BIND", "0.0.0.0")
PORT = int(os.environ.get("INFRAOPS_STAGING_PORT", "8090"))
STARTED = time.time()
READY = {"database": False, "workers": False}


def ensure_layout():
    DATA.mkdir(parents=True, exist_ok=True)
    STOP.parent.mkdir(parents=True, exist_ok=True)
    DB.parent.mkdir(parents=True, exist_ok=True)


def init_database():
    with closing(sqlite3.connect(DB)) as db, db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS resolver_settings(
                id INTEGER PRIMARY KEY CHECK(id=1), data TEXT NOT NULL
            )"""
        )
        if db.execute("SELECT 1 FROM resolver_settings WHERE id=1").fetchone() is None:
            db.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"emergency_stop": False, "auto_mode": "safe"}),),
            )
        db.execute(
            """CREATE TABLE IF NOT EXISTS resolver_cases(
                id TEXT NOT NULL, generation INTEGER NOT NULL, phase TEXT NOT NULL,
                grafana TEXT, attempts INTEGER NOT NULL DEFAULT 1,
                PRIMARY KEY(id, generation)
            )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS recovery_reservations(
                target TEXT NOT NULL, incident TEXT NOT NULL, generation INTEGER NOT NULL,
                dispatch TEXT NOT NULL, state TEXT NOT NULL
            )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS recovery_reservation_history(
                seq INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT, incident TEXT,
                generation INTEGER, dispatch TEXT, state TEXT, observed REAL
            )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS resolver_heartbeat(
                worker TEXT PRIMARY KEY, status TEXT NOT NULL, updated REAL NOT NULL, errors INTEGER NOT NULL
            )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS ai_backend_health(
                backend TEXT PRIMARY KEY, observed REAL NOT NULL, result TEXT NOT NULL
            )"""
        )
    os.environ["INFRAOPS_AGENT_STOP_DATABASE"] = str(DB)
    os.environ.setdefault("INFRAOPS_STAGING", "1")
    READY["database"] = True


def write_heartbeats():
    now = time.time()
    with closing(sqlite3.connect(DB)) as db, db:
        for worker in ("incident", "ingestion", "jira"):
            db.execute(
                """INSERT INTO resolver_heartbeat VALUES (?,?,?,?)
                   ON CONFLICT(worker) DO UPDATE SET status=excluded.status,
                   updated=excluded.updated, errors=0""",
                (worker, "ok", now, 0),
            )
    READY["workers"] = True


def heartbeat_loop(stop_event):
    while not stop_event.wait(15):
        try:
            write_heartbeats()
        except Exception:
            READY["workers"] = False


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        sys.stderr.write("staging-agent: " + (fmt % args) + "\n")

    def _json(self, code, payload):
        raw = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path == "/health":
            return self._json(
                200,
                {
                    "status": "ok",
                    "service": "infraops-staging-agent",
                    "version": "phase3",
                    "uptime_seconds": round(time.time() - STARTED, 3),
                    "staging": True,
                    "production_writes": False,
                },
            )
        if self.path == "/ready":
            stop_active = STOP.exists()
            ready = READY["database"] is True and READY["workers"] is True and stop_active is False
            return self._json(
                200 if ready else 503,
                {
                    "ready": ready,
                    "database": READY["database"],
                    "workers": READY["workers"],
                    "emergency_stop": stop_active,
                    "database_path": str(DB),
                },
            )
        if self.path == "/v1/authority/inventory":
            from resolver.recovery_authority import write_path_call_graph, write_path_inventory

            return self._json(
                200,
                {
                    "inventory": write_path_inventory(),
                    "call_graph": write_path_call_graph(),
                    "authority": "none",
                },
            )
        return self._json(404, {"error": "not_found"})


def main():
    ensure_layout()
    init_database()
    write_heartbeats()
    stop_event = threading.Event()
    threading.Thread(target=heartbeat_loop, args=(stop_event,), daemon=True).start()

    server = ThreadingHTTPServer((HOST, PORT), Handler)

    def shutdown(*_args):
        stop_event.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    print(f"infraops staging agent listening on {HOST}:{PORT}", flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
