#!/usr/bin/env python3
"""Controlled external staging recovery target.

Durable SQLite stores resource state and an authoritative dispatch ledger for
permanent replay protection. Display history may be pruned; the ledger is not.
Missing safety tables on an existing database fail closed — never recreate an
empty dispatch ledger under a retained resource identity.
"""
from __future__ import annotations

import json
import os
import re
import signal
import sqlite3
import threading
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse

# SEC-16 F-03: fail closed to loopback; staging compose sets bridge bind explicitly.
HOST = os.environ.get("INFRAOPS_RECOVERY_TARGET_BIND", "127.0.0.1")
PORT = int(os.environ.get("INFRAOPS_RECOVERY_TARGET_PORT", "8092"))
DATA = Path(os.environ.get("INFRAOPS_RECOVERY_TARGET_DATA", "/var/lib/infraops-recovery-target"))
DB_FILE = DATA / "target.sqlite"
RESOURCE_ID = os.environ.get("INFRAOPS_RECOVERY_TARGET_ID", "recovery-target:staging-v1")
SCHEMA_VERSION = "recovery-target-v2"
SHA256 = re.compile(r"^[a-f0-9]{64}$")
LOCK = threading.RLock()
STARTED = time.time()
STORAGE = {"ok": False, "reason": "uninitialized"}
REQUIRED_TABLES = ("target_meta", "target_state", "dispatch_ledger", "display_history")


def _connect():
    DATA.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_FILE, timeout=5, isolation_level=None)
    conn.execute("PRAGMA journal_mode=WAL")
    conn.execute("PRAGMA synchronous=FULL")
    return conn


def _table_names(db):
    return {
        r[0]
        for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
    }


def _create_schema(db):
    db.execute(
        """CREATE TABLE target_meta(
            key TEXT PRIMARY KEY, value TEXT NOT NULL
        )"""
    )
    db.execute(
        """CREATE TABLE target_state(
            id INTEGER PRIMARY KEY CHECK(id=1),
            resource_id TEXT NOT NULL,
            healthy INTEGER NOT NULL CHECK(healthy IN (0,1)),
            mutation_count INTEGER NOT NULL CHECK(mutation_count >= 0),
            last_dispatch TEXT,
            updated REAL NOT NULL
        )"""
    )
    db.execute(
        """CREATE TABLE dispatch_ledger(
            dispatch TEXT PRIMARY KEY,
            action TEXT NOT NULL,
            outcome TEXT NOT NULL,
            mutation_count INTEGER NOT NULL,
            observed REAL NOT NULL
        )"""
    )
    db.execute(
        """CREATE TABLE display_history(
            seq INTEGER PRIMARY KEY AUTOINCREMENT,
            dispatch TEXT NOT NULL,
            action TEXT NOT NULL,
            healthy_after INTEGER NOT NULL,
            mutation_count INTEGER NOT NULL,
            observed REAL NOT NULL
        )"""
    )


def _validate_integrity(db):
    names = _table_names(db)
    missing = [t for t in REQUIRED_TABLES if t not in names]
    if missing:
        return {"ok": False, "reason": "missing_safety_tables", "missing": missing}
    meta = {
        r[0]: r[1]
        for r in db.execute("SELECT key,value FROM target_meta").fetchall()
    }
    if meta.get("resource_id") != RESOURCE_ID:
        return {"ok": False, "reason": "identity_mismatch", "enrolled": meta.get("resource_id")}
    if meta.get("schema_version") != SCHEMA_VERSION:
        return {
            "ok": False,
            "reason": "schema_version_mismatch",
            "found": meta.get("schema_version"),
            "expected": SCHEMA_VERSION,
        }
    state = db.execute(
        "SELECT resource_id,healthy,mutation_count,last_dispatch,updated FROM target_state WHERE id=1"
    ).fetchone()
    if state is None:
        return {"ok": False, "reason": "missing_target_state"}
    resource_id, healthy, mutation_count, last_dispatch, updated = state
    if resource_id != RESOURCE_ID:
        return {"ok": False, "reason": "state_identity_mismatch"}
    if healthy not in (0, 1):
        return {"ok": False, "reason": "invalid_healthy"}
    if type(mutation_count) is not int or mutation_count < 0:
        return {"ok": False, "reason": "invalid_mutation_count"}
    if type(updated) not in (int, float):
        return {"ok": False, "reason": "invalid_updated"}
    applied = db.execute(
        "SELECT COUNT(*), COALESCE(MAX(mutation_count),0) FROM dispatch_ledger WHERE outcome='applied'"
    ).fetchone()
    applied_count, max_applied = applied
    if type(applied_count) is not int or type(max_applied) is not int:
        return {"ok": False, "reason": "invalid_ledger_aggregate"}
    if max_applied > mutation_count:
        return {"ok": False, "reason": "mutation_count_behind_ledger"}
    if last_dispatch is not None:
        led = db.execute(
            "SELECT outcome,mutation_count FROM dispatch_ledger WHERE dispatch=?",
            (last_dispatch,),
        ).fetchone()
        if led is None:
            return {"ok": False, "reason": "last_dispatch_missing_from_ledger"}
    return {
        "ok": True,
        "mutation_count": mutation_count,
        "healthy": healthy == 1,
        "applied_ledger_rows": applied_count,
    }


def init_storage():
    """Explicit first enrollment vs existing DB. Never recreate missing ledgers."""
    global STORAGE
    with LOCK:
        try:
            fresh = not DB_FILE.exists()
            with closing(_connect()) as db:
                db.execute("BEGIN IMMEDIATE")
                names = _table_names(db)
                if fresh or not names:
                    if names:
                        db.execute("ROLLBACK")
                        STORAGE = {"ok": False, "reason": "nonempty_unrecognized_database"}
                        return
                    _create_schema(db)
                    db.execute(
                        "INSERT INTO target_meta VALUES ('resource_id', ?)",
                        (RESOURCE_ID,),
                    )
                    db.execute(
                        "INSERT INTO target_meta VALUES ('schema_version', ?)",
                        (SCHEMA_VERSION,),
                    )
                    db.execute(
                        "INSERT INTO target_state VALUES (1,?,?,?,?,?)",
                        (RESOURCE_ID, 1, 0, None, time.time()),
                    )
                    db.commit()
                    STORAGE = {"ok": True, "reason": "initialized", "schema_version": SCHEMA_VERSION}
                    return
                # Existing database: require full safety schema; never CREATE IF NOT EXISTS.
                check = _validate_integrity(db)
                if check.get("ok") is not True:
                    db.execute("ROLLBACK")
                    STORAGE = {"ok": False, **{k: v for k, v in check.items() if k != "ok"}}
                    return
                db.commit()
                STORAGE = {
                    "ok": True,
                    "reason": "loaded",
                    "schema_version": SCHEMA_VERSION,
                    "mutation_count": check["mutation_count"],
                }
        except Exception as exc:
            STORAGE = {"ok": False, "reason": f"storage_error:{type(exc).__name__}"}


def observe():
    with LOCK:
        if STORAGE.get("ok") is not True:
            return {
                "resource_id": RESOURCE_ID,
                "healthy": False,
                "mutation_count": None,
                "storage_ok": False,
                "storage_reason": STORAGE.get("reason"),
                "source": "recovery_target_observe",
            }
        with closing(_connect()) as db:
            check = _validate_integrity(db)
            if check.get("ok") is not True:
                STORAGE["ok"] = False
                STORAGE["reason"] = check.get("reason")
                return {
                    "resource_id": RESOURCE_ID,
                    "healthy": False,
                    "mutation_count": None,
                    "storage_ok": False,
                    "storage_reason": check.get("reason"),
                    "source": "recovery_target_observe",
                }
            row = db.execute(
                "SELECT resource_id,healthy,mutation_count,last_dispatch,updated FROM target_state WHERE id=1"
            ).fetchone()
        return {
            "resource_id": row[0],
            "healthy": row[1] == 1,
            "mutation_count": int(row[2]),
            "last_dispatch": row[3],
            "updated": row[4],
            "storage_ok": True,
            "source": "recovery_target_observe",
        }


def readiness():
    """Separate process liveness from storage readiness for recovery execution."""
    storage_ok = STORAGE.get("ok") is True
    obs = observe() if storage_ok else {
        "healthy": False,
        "storage_ok": False,
        "storage_reason": STORAGE.get("reason"),
        "mutation_count": None,
    }
    return {
        "resource_id": RESOURCE_ID,
        "service": "infraops-recovery-target",
        "uptime_seconds": round(time.time() - STARTED, 3),
        "process_alive": True,
        "storage_ok": obs.get("storage_ok") is True,
        "storage_reason": STORAGE.get("reason") if obs.get("storage_ok") is not True else "ok",
        "application_healthy": obs.get("healthy") is True,
        "mutation_count": obs.get("mutation_count"),
        "ready_for_recovery": obs.get("storage_ok") is True,
        "staging": True,
    }


def mutate(*, action, dispatch):
    if action not in ("fail", "heal", "start"):
        raise ValueError("invalid_action")
    if not isinstance(dispatch, str) or not SHA256.fullmatch(dispatch):
        raise ValueError("invalid_dispatch")
    with LOCK:
        if STORAGE.get("ok") is not True:
            return {
                "status": "storage_blocked",
                "reason": STORAGE.get("reason"),
                "resource_id": RESOURCE_ID,
                "writes": 0,
                "mutation_result": "REJECTED_BEFORE_MUTATION",
            }
        with closing(_connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                check = _validate_integrity(db)
                if check.get("ok") is not True:
                    db.execute("ROLLBACK")
                    STORAGE["ok"] = False
                    STORAGE["reason"] = check.get("reason")
                    return {
                        "status": "storage_blocked",
                        "reason": check.get("reason"),
                        "writes": 0,
                        "mutation_result": "REJECTED_BEFORE_MUTATION",
                    }
                prior = db.execute(
                    "SELECT outcome,mutation_count FROM dispatch_ledger WHERE dispatch=?",
                    (dispatch,),
                ).fetchone()
                if prior is not None:
                    db.execute("ROLLBACK")
                    return {
                        "status": "replay_blocked",
                        "resource_id": RESOURCE_ID,
                        "writes": 0,
                        "prior_outcome": prior[0],
                        "mutation_count": prior[1],
                        "mutation_result": "REPLAY_DETECTED",
                        "dispatch": dispatch,
                    }
                row = db.execute(
                    "SELECT healthy,mutation_count FROM target_state WHERE id=1 AND resource_id=?",
                    (RESOURCE_ID,),
                ).fetchone()
                healthy, mutation_count = row
                stamp = time.time()
                # Persist terminal no-op outcomes so the dispatch never becomes a later mutation.
                if action in ("heal", "start") and healthy == 1:
                    db.execute(
                        """INSERT INTO dispatch_ledger(dispatch,action,outcome,mutation_count,observed)
                           VALUES (?,?,?,?,?)""",
                        (dispatch, action, "noop_already_healthy", mutation_count, stamp),
                    )
                    db.commit()
                    return {
                        "status": "already_healthy",
                        "resource_id": RESOURCE_ID,
                        "writes": 0,
                        "mutation_count": mutation_count,
                        "mutation_result": "NO_OP",
                        "dispatch": dispatch,
                    }
                if action == "fail" and healthy == 0:
                    db.execute(
                        """INSERT INTO dispatch_ledger(dispatch,action,outcome,mutation_count,observed)
                           VALUES (?,?,?,?,?)""",
                        (dispatch, action, "noop_already_failed", mutation_count, stamp),
                    )
                    db.commit()
                    return {
                        "status": "already_failed",
                        "resource_id": RESOURCE_ID,
                        "writes": 0,
                        "healthy": False,
                        "mutation_count": mutation_count,
                        "mutation_result": "NO_OP",
                        "dispatch": dispatch,
                    }
                new_healthy = 1 if action in ("heal", "start") else 0
                new_count = mutation_count + 1
                db.execute(
                    """UPDATE target_state
                       SET healthy=?, mutation_count=?, last_dispatch=?, updated=?
                       WHERE id=1 AND resource_id=? AND mutation_count=?""",
                    (new_healthy, new_count, dispatch, stamp, RESOURCE_ID, mutation_count),
                )
                if db.execute("SELECT changes()").fetchone()[0] != 1:
                    db.execute("ROLLBACK")
                    return {"status": "cas_lost", "writes": 0, "mutation_result": "UNKNOWN"}
                db.execute(
                    """INSERT INTO dispatch_ledger(dispatch,action,outcome,mutation_count,observed)
                       VALUES (?,?,?,?,?)""",
                    (dispatch, action, "applied", new_count, stamp),
                )
                db.execute(
                    """INSERT INTO display_history(dispatch,action,healthy_after,mutation_count,observed)
                       VALUES (?,?,?,?,?)""",
                    (dispatch, action, new_healthy, new_count, stamp),
                )
                db.execute(
                    """DELETE FROM display_history WHERE seq NOT IN (
                         SELECT seq FROM display_history ORDER BY seq DESC LIMIT 50
                       )"""
                )
                db.commit()
                return {
                    "status": "applied",
                    "resource_id": RESOURCE_ID,
                    "writes": 1,
                    "healthy": new_healthy == 1,
                    "mutation_count": new_count,
                    "dispatch": dispatch,
                    "mutation_result": "CONFIRMED_APPLIED",
                }
            except Exception as exc:
                try:
                    db.execute("ROLLBACK")
                except Exception:
                    pass
                return {
                    "status": "error",
                    "error": type(exc).__name__,
                    "writes": 0,
                    "mutation_result": "AMBIGUOUS",
                }


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt, *args):
        return

    def _json(self, code, payload):
        raw = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def _read(self):
        length = int(self.headers.get("Content-Length") or "0")
        if length < 0 or length > 65536:
            raise ValueError("Invalid body")
        raw = self.rfile.read(length) if length else b"{}"
        payload = json.loads(raw.decode("utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("Invalid JSON object")
        return payload

    def do_GET(self):
        path = urlparse(self.path).path
        if path in ("/health", "/observe"):
            body = observe()
            if body.get("storage_ok") is not True:
                return self._json(503, body)
            code = 200 if body.get("healthy") is True else 503
            return self._json(code, body)
        if path == "/ready":
            body = readiness()
            code = 200 if body.get("ready_for_recovery") is True else 503
            return self._json(code, body)
        if path == "/metrics":
            obs = observe()
            storage_ok = 1 if obs.get("storage_ok") is True else 0
            healthy = 1 if obs.get("healthy") is True else 0
            mutations = obs.get("mutation_count")
            mutation_line = (
                f"infraops_recovery_target_mutation_count {int(mutations)}"
                if type(mutations) is int
                else "# infraops_recovery_target_mutation_count NaN"
            )
            body = (
                "# HELP infraops_recovery_target_storage_ok Target durable storage healthy.\n"
                "# TYPE infraops_recovery_target_storage_ok gauge\n"
                f"infraops_recovery_target_storage_ok {storage_ok}\n"
                "# HELP infraops_recovery_target_healthy Resource health.\n"
                "# TYPE infraops_recovery_target_healthy gauge\n"
                f"infraops_recovery_target_healthy {healthy}\n"
                "# HELP infraops_recovery_target_mutation_count Durable mutation count.\n"
                "# TYPE infraops_recovery_target_mutation_count gauge\n"
                f"{mutation_line}\n"
            ).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/identity":
            # Process liveness only — storage corruption must not look ready.
            body = readiness()
            code = 200 if body.get("process_alive") else 503
            # Explicit: HTTP 200 on identity does NOT imply ready_for_recovery.
            return self._json(code, body)
        if path == "/history":
            if STORAGE.get("ok") is not True:
                return self._json(503, {"error": STORAGE.get("reason")})
            with LOCK, closing(_connect()) as db:
                rows = db.execute(
                    """SELECT dispatch,action,healthy_after,mutation_count,observed
                       FROM display_history ORDER BY seq DESC LIMIT 50"""
                ).fetchall()
            return self._json(
                200,
                {
                    "resource_id": RESOURCE_ID,
                    "history": [
                        {
                            "dispatch": r[0],
                            "action": r[1],
                            "healthy_after": r[2] == 1,
                            "mutation_count": r[3],
                            "observed": r[4],
                        }
                        for r in rows
                    ],
                },
            )
        return self._json(404, {"error": "not_found"})

    def do_POST(self):
        path = urlparse(self.path).path
        try:
            payload = self._read()
            if path == "/fail":
                return self._json(200, mutate(action="fail", dispatch=payload.get("dispatch")))
            if path in ("/heal", "/start"):
                return self._json(
                    200,
                    mutate(action="heal" if path == "/heal" else "start", dispatch=payload.get("dispatch")),
                )
            return self._json(404, {"error": "not_found"})
        except Exception as exc:
            return self._json(400, {"error": str(exc)})


def main():
    init_storage()
    server = ThreadingHTTPServer((HOST, PORT), Handler)

    def shutdown(*_args):
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    print(
        f"infraops recovery target listening on {HOST}:{PORT} id={RESOURCE_ID} storage={STORAGE}",
        flush=True,
    )
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
