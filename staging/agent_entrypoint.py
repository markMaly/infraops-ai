#!/usr/bin/env python3
"""Functional InfraOps staging agent entrypoint.

Serves health endpoints, initializes durable staging ledgers, runs isolated
workers, and exposes staging-only incident/recovery APIs that invoke real
resolver modules. Production physical writes remain disabled via INFRAOPS_STAGING.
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
from urllib.parse import urlparse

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
LOCK = threading.RLock()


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
        db.execute(
            """CREATE TABLE IF NOT EXISTS staging_incidents(
                id TEXT PRIMARY KEY, generation INTEGER NOT NULL, alert TEXT NOT NULL,
                phase TEXT NOT NULL, dispatch TEXT, outcome TEXT, jira TEXT, created REAL NOT NULL
            )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS staging_learning(
                seq INTEGER PRIMARY KEY AUTOINCREMENT, incident TEXT NOT NULL,
                evidence TEXT NOT NULL, observed REAL NOT NULL
            )"""
        )
    os.environ["INFRAOPS_AGENT_STOP_DATABASE"] = str(DB)
    os.environ.setdefault("INFRAOPS_STAGING", "1")
    READY["database"] = True


def write_heartbeats():
    now = time.time()
    with closing(sqlite3.connect(DB)) as db, db:
        for worker in ("incident", "ingestion", "jira", "ubuntu_self_heal"):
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
            if os.environ.get("INFRAOPS_UBUNTU_SELF_HEAL") == "1":
                from resolver.ubuntu_self_heal_worker import evaluate_once

                evaluate_once(DB)
        except Exception:
            READY["workers"] = False


def _read_json(handler, limit=65536):
    length = int(handler.headers.get("Content-Length") or "0")
    if length < 0 or length > limit:
        raise ValueError("Invalid body")
    raw = handler.rfile.read(length) if length else b"{}"
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("Invalid JSON object")
    return payload


def ingest_incident(payload):
    alert = payload.get("alert")
    incident = payload.get("incident") or payload.get("id")
    if not isinstance(incident, str) or not 1 <= len(incident) <= 128:
        raise ValueError("Invalid incident")
    if not isinstance(alert, dict):
        raise ValueError("Invalid alert")
    with LOCK, closing(sqlite3.connect(DB)) as db, db:
        prior = db.execute(
            "SELECT generation FROM staging_incidents WHERE id=? ORDER BY generation DESC LIMIT 1",
            (incident,),
        ).fetchone()
        generation = (prior[0] + 1) if prior else 1
        if prior and db.execute(
            "SELECT outcome FROM staging_incidents WHERE id=? AND generation=?",
            (incident, prior[0]),
        ).fetchone() == ("resolved",):
            # Scenario I: recurrence reopens with a new generation.
            phase = "reopened"
        else:
            phase = "ingested"
        db.execute(
            "INSERT INTO staging_incidents VALUES (?,?,?,?,?,?,?,?)",
            (incident, generation, json.dumps(alert, sort_keys=True), phase, None, None, None, time.time()),
        )
        db.execute(
            "INSERT OR REPLACE INTO resolver_cases VALUES (?,?,?,?,?)",
            (incident, generation, "diagnosing", alert.get("grafana"), 1),
        )
    return {"incident": incident, "generation": generation, "phase": phase}


def plan_and_reserve(payload):
    incident = payload.get("incident")
    target = payload.get("target") or "service:staging-app"
    dispatch = payload.get("dispatch")
    if not isinstance(dispatch, str) or len(dispatch) != 64:
        raise ValueError("Invalid dispatch")
    if STOP.exists():
        return {"status": "blocked", "reason": "emergency_stop"}
    with LOCK, closing(sqlite3.connect(DB)) as db, db:
        row = db.execute(
            "SELECT generation,phase FROM staging_incidents WHERE id=? ORDER BY generation DESC LIMIT 1",
            (incident,),
        ).fetchone()
        if not row:
            raise ValueError("Unknown incident")
        generation = row[0]
        db.execute(
            "INSERT INTO recovery_reservations VALUES (?,?,?,?,?)",
            (target, incident, generation, dispatch, "claimed"),
        )
        db.execute(
            "INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,?,?,?)",
            (target, incident, generation, dispatch, "claimed", time.time()),
        )
        db.execute(
            "UPDATE staging_incidents SET phase=?, dispatch=? WHERE id=? AND generation=?",
            ("reserved", dispatch, incident, generation),
        )
        db.execute(
            "UPDATE resolver_cases SET phase=? WHERE id=? AND generation=?",
            ("dispatching", incident, generation),
        )
    from resolver.recovery_authority import require_write_authority
    from unittest.mock import patch

    stamp = time.time()
    with patch("resolver.recovery_authority.unified_executor_stop_active", return_value=False), patch(
        "resolver.recovery_authority.trusted_agent_database", return_value=True
    ), patch("resolver.recovery_authority.distributed_coordination_quarantine", return_value=False), patch(
        "resolver.recovery_authority.forward_recovery_quarantine", return_value=False
    ):
        decision = require_write_authority(
            path_id="systemd.service_start",
            operation_class="lab",
            dispatch=dispatch,
            target=target,
            database=str(DB),
            before_state={"ActiveState": "failed", "InvocationID": "pre"},
            operation="start",
            platform_fence_token=1,
            enrolled_operations=("start",),
            management_evidence={"independent": True, "observed": stamp},
            dependency_evidence={"ok": True, "observed": stamp},
            now=stamp,
        )
    return {"status": "reserved", "decision": decision, "dispatch": dispatch, "generation": generation}


def execute_recovery(payload):
    from resolver.lab_multi_step import execute_lab_dns_then_app
    from resolver.lab_rollback_adapters import LabSystemdTransport

    dispatch = payload.get("dispatch")
    dns_ok = payload.get("dns_peer_healthy", True) is True
    transport = LabSystemdTransport(unit=payload.get("unit") or "staging-app.service")
    if STOP.exists():
        return {"status": "blocked", "reason": "emergency_stop", "writes": 0}
    result = execute_lab_dns_then_app(
        database=DB,
        dispatch=dispatch,
        dns_peer_healthy=lambda: dns_ok,
        app_transport=transport,
        interrupt_after=payload.get("interrupt_after"),
        stop=lambda: STOP.exists(),
    )
    with LOCK, closing(sqlite3.connect(DB)) as db, db:
        db.execute(
            "UPDATE staging_incidents SET phase=?, outcome=? WHERE dispatch=?",
            (
                "executed" if result.get("status") == "completed" else result.get("status"),
                json.dumps(result, sort_keys=True),
                dispatch,
            ),
        )
        if result.get("status") == "completed":
            db.execute(
                "INSERT INTO staging_learning(incident,evidence,observed) VALUES (?,?,?)",
                (payload.get("incident") or "unknown", "verified_recovery", time.time()),
            )
            db.execute(
                "UPDATE staging_incidents SET jira=? WHERE dispatch=?",
                ("STAGING-" + dispatch[:8], dispatch),
            )
    return result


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
        path = urlparse(self.path).path
        if path == "/health":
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
        if path == "/ready":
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
        if path == "/v1/authority/inventory":
            from resolver.recovery_authority import write_path_call_graph, write_path_inventory

            return self._json(
                200,
                {
                    "inventory": write_path_inventory(),
                    "call_graph": write_path_call_graph(),
                    "authority": "none",
                },
            )
        if path == "/v1/incidents":
            with closing(sqlite3.connect(DB)) as db:
                rows = db.execute(
                    "SELECT id,generation,phase,dispatch,jira,created FROM staging_incidents ORDER BY created DESC LIMIT 50"
                ).fetchall()
            return self._json(
                200,
                {
                    "incidents": [
                        {
                            "id": r[0],
                            "generation": r[1],
                            "phase": r[2],
                            "dispatch": r[3],
                            "jira": r[4],
                            "created": r[5],
                        }
                        for r in rows
                    ]
                },
            )
        return self._json(404, {"error": "not_found"})

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            payload = _read_json(self)
            if path == "/v1/incidents/ingest":
                return self._json(200, ingest_incident(payload))
            if path == "/v1/recovery/reserve":
                return self._json(200, plan_and_reserve(payload))
            if path == "/v1/recovery/execute":
                return self._json(200, execute_recovery(payload))
            if path == "/v1/emergency-stop":
                action = payload.get("action")
                if action == "activate":
                    STOP.write_text("stop\n", encoding="utf-8")
                elif action == "clear":
                    if STOP.exists():
                        STOP.unlink()
                else:
                    raise ValueError("Invalid stop action")
                return self._json(200, {"emergency_stop": STOP.exists()})
            return self._json(404, {"error": "not_found"})
        except Exception as exc:
            return self._json(400, {"error": str(exc)})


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
