"""Runtime Ubuntu self-heal worker.

Observes heartbeats and service state, then admits restarts only through
`admit_self_restart`. Production unattended reboot remains disabled.
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from .ubuntu_host_adapter import (
    admit_self_restart,
    network_observation,
    self_healing_capability_report,
)
from .worker_diagnostics import log_worker_failure

DEFAULT_UNIT = "infraops-agent.service"
HEARTBEAT_STALE_SECONDS = 90
STARTUP_GRACE_SECONDS = 30
BUDGET_PER_HOUR = 2
COOLDOWN_SECONDS = 300


def _database():
    raw = os.environ.get("INFRAOPS_AGENT_STOP_DATABASE") or os.environ.get("INFRAOPS_STAGING_DATA")
    if not raw:
        return None
    path = Path(raw)
    if path.is_dir():
        path = path / "agent.sqlite"
    return path


def observe_heartbeat_age(database, *, now=None, worker="incident"):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='resolver_heartbeat'"
        ).fetchone():
            return None
        row = db.execute(
            "SELECT updated FROM resolver_heartbeat WHERE worker=?",
            (worker,),
        ).fetchone()
    if not row:
        return None
    stamp = row[0]
    if type(stamp) not in (int, float):
        return None
    return max(0.0, float(now) - float(stamp))


def count_failures(database, unit, *, now=None, window=3600):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS ubuntu_self_heal_events(
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                unit TEXT NOT NULL,
                event TEXT NOT NULL,
                observed REAL NOT NULL
            )"""
        )
        return db.execute(
            "SELECT COUNT(*) FROM ubuntu_self_heal_events WHERE unit=? AND event='failure' AND observed>?",
            (unit, now - window),
        ).fetchone()[0]


def record_event(database, unit, event, *, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS ubuntu_self_heal_events(
                seq INTEGER PRIMARY KEY AUTOINCREMENT,
                unit TEXT NOT NULL,
                event TEXT NOT NULL,
                observed REAL NOT NULL
            )"""
        )
        db.execute(
            "INSERT INTO ubuntu_self_heal_events(unit,event,observed) VALUES (?,?,?)",
            (unit, event, now),
        )


def budget_remaining(database, unit, *, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS ubuntu_self_heal_reservations(
                dispatch TEXT PRIMARY KEY, unit TEXT NOT NULL, state TEXT NOT NULL, observed REAL NOT NULL
            )"""
        )
        used = db.execute(
            "SELECT COUNT(*) FROM ubuntu_self_heal_reservations WHERE unit=? AND observed>?",
            (unit, now - 3600),
        ).fetchone()[0]
    return max(0, BUDGET_PER_HOUR - int(used))


def cooldown_ok(database, unit, *, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='ubuntu_self_heal_reservations'"
        ).fetchone():
            return True
        row = db.execute(
            "SELECT MAX(observed) FROM ubuntu_self_heal_reservations WHERE unit=?",
            (unit,),
        ).fetchone()
    if not row or row[0] is None:
        return True
    return (now - float(row[0])) >= COOLDOWN_SECONDS


def unresolved_external_writes(database):
    with closing(sqlite3.connect(database)) as db:
        tables = {name for (name,) in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "repair_transactions" in tables:
            if db.execute(
                "SELECT 1 FROM repair_transactions WHERE state IN ('applying','uncertain','verification_unknown') LIMIT 1"
            ).fetchone():
                return True
        if "ubuntu_self_heal_reservations" in tables:
            if db.execute(
                "SELECT 1 FROM ubuntu_self_heal_reservations WHERE state='executing' LIMIT 1"
            ).fetchone():
                return True
    return False


def collect_network_sample(*, links=None, routes=None, dns_ok=None, internet_ok=None, management_ok=None):
    """Periodic network observation helper for staging/host collectors."""
    return network_observation(
        links=links,
        routes=routes,
        dns_ok=dns_ok,
        internet_ok=internet_ok,
        management_ok=management_ok,
        observed=time.time(),
    )


def evaluate_once(
    database,
    *,
    unit=None,
    service_active_state="failed",
    dispatch=None,
    observe_service=None,
    now=None,
):
    """Single evaluation tick used by the worker and staging acceptance."""
    now = time.time() if now is None else now
    unit = unit or os.environ.get("INFRAOPS_UBUNTU_SELF_HEAL_UNIT", DEFAULT_UNIT)
    path = Path(database)
    age = observe_heartbeat_age(path, now=now)
    if age is None:
        return {
            "authorized": False,
            "reason": "missing_heartbeat",
            "capability": self_healing_capability_report(integrated=True, tested=True),
        }
    if observe_service is not None:
        service_active_state = observe_service()
    failures = count_failures(path, unit, now=now)
    if age > HEARTBEAT_STALE_SECONDS:
        record_event(path, unit, "failure", now=now)
        failures = count_failures(path, unit, now=now)
    if dispatch is None:
        import hashlib

        dispatch = hashlib.sha256(f"{unit}:{int(now)}".encode()).hexdigest()
    decision = admit_self_restart(
        database=path,
        dispatch=dispatch,
        unit=unit,
        now=now,
        heartbeat_age_seconds=age,
        startup_grace_seconds=STARTUP_GRACE_SECONDS,
        consecutive_failures=failures,
        budget_remaining=budget_remaining(path, unit, now=now),
        cooldown_ok=cooldown_ok(path, unit, now=now),
        unresolved_external_writes=unresolved_external_writes(path),
        service_active_state=service_active_state,
        stop_active=None,
    )
    return decision


def ubuntu_self_heal_worker():
    """Optional host worker; enabled only when INFRAOPS_UBUNTU_SELF_HEAL=1."""
    while True:
        try:
            if os.environ.get("INFRAOPS_UBUNTU_SELF_HEAL") == "1":
                db = _database()
                if db is not None and db.exists():
                    decision = evaluate_once(db)
                    # Admission only; actual restart transport remains lab/executor gated.
                    with closing(sqlite3.connect(db)) as conn, conn:
                        conn.execute(
                            """CREATE TABLE IF NOT EXISTS ubuntu_self_heal_latest(
                                scope TEXT PRIMARY KEY, observed REAL, result TEXT
                            )"""
                        )
                        conn.execute(
                            "INSERT OR REPLACE INTO ubuntu_self_heal_latest VALUES (?,?,?)",
                            ("global", time.time(), json.dumps(decision)),
                        )
        except Exception as exc:
            log_worker_failure("ubuntu_self_heal", exc)
        time.sleep(30)
