"""Authoritative DNS peer reservation persistence (infrastructure).

Atomic BEGIN IMMEDIATE + process flock. Does not grant recovery authority.
"""
from __future__ import annotations

import math
import re
import sqlite3
import time
from contextlib import closing


def reserve_authoritative_dns_peer(database, *, peer, incident, generation, dispatch, now=None):
    """Authoritative DNS1/DNS2 reservation: atomic BEGIN IMMEDIATE + process flock.

    Exclusion check and claim share one writer transaction so a sibling cannot
    land between check and insert. A process-level flock serializes hosts that
    share the reservation DB path. Never leaves an orphan claim on exclusion.
    """
    from resolver.infrastructure.persistence.recovery_schema import recovery_reservation_schema
    from resolver.executor_guard import forward_recovery_quarantine, recovery_domain_conflict
    import fcntl
    from pathlib import Path

    if peer not in ("dns1", "dns2"):
        return "peer_invalid"
    if (
        not isinstance(dispatch, str)
        or not re.fullmatch(r"[a-f0-9]{64}", dispatch)
        or not isinstance(incident, str)
        or not incident
        or len(incident) > 256
        or type(generation) is not int
        or generation < 1
    ):
        raise ValueError("Invalid recovery reservation")
    now = time.time() if now is None else now
    if type(now) not in (int, float) or not math.isfinite(now) or now < 0:
        raise ValueError("Invalid reservation timestamp")
    target = "service:" + peer
    lock_path = Path(str(database) + ".dns_reserve.lock")
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with open(lock_path, "a+", encoding="utf-8") as lock_file:
        fcntl.flock(lock_file.fileno(), fcntl.LOCK_EX)
        with closing(sqlite3.connect(database, timeout=10)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            recovery_reservation_schema(db)
            # Global redundancy exclusion for the Technitium peer pair.
            conflict = db.execute(
                "SELECT target,state FROM recovery_reservations WHERE target IN (?,?) LIMIT 1",
                ("service:dns1", "service:dns2"),
            ).fetchone()
            if conflict:
                return "redundancy_exclusion"
            hist = db.execute(
                """SELECT 1 FROM recovery_reservation_history
                   WHERE target IN (?,?) AND state IN ('claimed','awaiting_executor_ack','quarantined')
                   AND dispatch=? LIMIT 1""",
                ("service:dns1", "service:dns2", dispatch),
            ).fetchone()
            if hist:
                return "duplicate"
            if forward_recovery_quarantine(db) or db.execute(
                "SELECT 1 FROM recovery_multi_gate LIMIT 1"
            ).fetchone():
                return "busy"
            case = db.execute(
                "SELECT generation,phase,grafana FROM resolver_cases WHERE id=?",
                (incident,),
            ).fetchone()
            if case != (generation, "resolving", "firing"):
                return "case_changed"
            row = db.execute(
                "SELECT incident,generation,dispatch,state FROM recovery_reservations WHERE target=?",
                (target,),
            ).fetchone()
            if row:
                return "quarantined" if row[3] == "quarantined" else "busy"
            if db.execute(
                "SELECT 1 FROM recovery_reservations WHERE dispatch=? "
                "UNION ALL SELECT 1 FROM recovery_reservation_history WHERE dispatch=?",
                (dispatch, dispatch),
            ).fetchone():
                return "duplicate"
            if db.execute(
                "SELECT 1 FROM recovery_reservations WHERE incident=? AND generation=?",
                (incident, generation),
            ).fetchone():
                return "busy"
            active = db.execute(
                "SELECT COUNT(*) FROM recovery_reservations WHERE state IN "
                "('pre_dispatch','claimed','awaiting_executor_ack')"
            ).fetchone()[0]
            if active >= 4:
                return "busy"
            if db.execute(
                "SELECT 1 FROM recovery_reservations WHERE target LIKE 'network:%' LIMIT 1"
            ).fetchone():
                return "busy"
            try:
                if recovery_domain_conflict(db, target):
                    return "busy"
            except (ValueError, TypeError, AttributeError, sqlite3.Error):
                return "topology_unavailable"
            recent = db.execute(
                "SELECT COUNT(*) FROM recovery_reservation_history WHERE state='claimed' AND observed>=?",
                (now - 3600,),
            ).fetchone()[0]
            pending = db.execute(
                "SELECT COUNT(*) FROM recovery_reservations WHERE state='pre_dispatch'"
            ).fetchone()[0]
            if recent + pending >= 12:
                return "busy"
            db.execute(
                "INSERT INTO recovery_reservations VALUES (?,?,?,?,?,?)",
                (target, incident, generation, dispatch, now, "claimed"),
            )
            db.execute(
                "INSERT INTO recovery_reservation_history"
                "(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,?,?,?)",
                (target, incident, generation, dispatch, "claimed", now),
            )
    return "claimed"


def settle_authoritative_dns_reservation(
    db,
    *,
    incident,
    generation,
    dispatch,
    now,
    ledger_verified: bool,
):
    """Advance DNS reservation from durable ledger verified — never invents verified_repair rows."""
    from resolver.infrastructure.persistence.recovery_schema import recovery_reservation_schema
    recovery_reservation_schema(db)
    rows = db.execute(
        "SELECT target,dispatch,state FROM recovery_reservations WHERE incident=? AND generation=?",
        (incident, generation),
    ).fetchall()
    for target, reserved_dispatch, state in rows:
        if state == "quarantined":
            continue
        if ledger_verified is True and reserved_dispatch == dispatch:
            next_state = "awaiting_executor_ack"
        else:
            next_state = "quarantined"
        if state == next_state:
            continue
        db.execute(
            "INSERT INTO recovery_reservation_history"
            "(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,?,?,?)",
            (target, incident, generation, reserved_dispatch, next_state, now),
        )
        db.execute(
            "UPDATE recovery_reservations SET state=? WHERE target=? AND dispatch=?",
            (next_state, target, reserved_dispatch),
        )
    return "awaiting_executor_ack" if ledger_verified is True else "quarantined"


