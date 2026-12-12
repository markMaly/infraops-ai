"""Legacy single-slot DNS recovery reservation. Never grants production authority.

Canonical Technitium / dual-peer reservation lives in
``recovery_orchestration.reserve_authoritative_dns_peer`` (BEGIN IMMEDIATE + flock).
This module retains the classic ``dns_recovery_reservation`` slot table for the
legacy ``dns_service_recovery_candidate`` path only — do not use it for new
autonomous Technitium recovery.

All participants must use the same trusted database. No expiry or automatic
release after ambiguous execution. Not a distributed or host-local fence.
"""
import math
import re
import sqlite3
from contextlib import closing
from .dns_failure_detection import classify


def reserve(database, role, dispatch, enrollment, plain, encrypted, services, *, now):
    """Legacy single-slot claim. Prefer ``reserve_authoritative_dns_peer`` for Technitium."""
    if role not in ("dns1","dns2") or not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
        return False
    if type(now) not in (int,float) or not math.isfinite(now):
        return False
    try:
        diagnosis=classify(enrollment,plain,encrypted,services,now=now)
        peer="dns2" if role=="dns1" else "dns1"
        members=diagnosis["members"]
        if members[role]["state"]!="STOPPED_SERVICE_SUSPECTED" or not members[peer]["classic_healthy"] or members[peer]["process"]!="running":
            return False
        with closing(sqlite3.connect(database,timeout=2)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            from .candidate_recovery_coordination import conflict
            if conflict(db,"dns"):
                return False
            db.execute("""CREATE TABLE IF NOT EXISTS dns_recovery_reservation (
                slot INTEGER PRIMARY KEY CHECK(slot=1), role TEXT NOT NULL,
                dispatch TEXT UNIQUE NOT NULL, created REAL NOT NULL,
                state TEXT NOT NULL CHECK(state IN ('claimed','uncertain'))
            )""")
            if quarantine(db):
                return False
            # Released history clears the global gate but never authorizes replay.
            tables={name.lower() for name, in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            for name in ("dns_recovery_attempts","dns_recovery_fences","dns_recovery_verification","dns_operator_release"):
                if name in tables and db.execute("SELECT 1 FROM "+name+" WHERE dispatch=? LIMIT 1",(dispatch,)).fetchone():
                    return False
            db.execute("INSERT INTO dns_recovery_reservation VALUES (1,?,?,?,'claimed')",(role,dispatch,now))
        return True
    except Exception:
        return False


def mark_uncertain(database, role, dispatch):
    """Preserve reservation following a timeout; never remove it."""
    try:
        with closing(sqlite3.connect(database,timeout=2)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            return db.execute("UPDATE dns_recovery_reservation SET state='uncertain' WHERE slot=1 AND role=? AND dispatch=? AND state='claimed'",(role,dispatch)).rowcount==1
    except Exception:
        return False


def quarantine(db):
    """Retained DNS history blocks writes until an authorized release exists.

    Active reservations always block, even when a release row exists for the
    same dispatch. That coexistence is treated as a consistency incident.
    Verified attempts are not automatic releases. History is never deleted.
    """
    try:
        tables={name.lower():kind for name,kind in db.execute("SELECT name,type FROM sqlite_master")}
        from .dns_operator_release import release_ledger_status
        released,corrupt=release_ledger_status(db)
        if corrupt:
            return True
        # PR-AUD-002: any active reservation blocks subsequent recovery.
        if "dns_recovery_reservation" in tables:
            if tables["dns_recovery_reservation"]!="table":
                return True
            try:
                rows=db.execute("SELECT role,dispatch,state FROM dns_recovery_reservation").fetchall()
            except Exception:
                return True
            if rows:
                return True
            # Malformed empty reservation schemas still fail closed.
            columns={row[1].lower() for row in db.execute("PRAGMA table_info(dns_recovery_reservation)")}
            if not {"slot","role","dispatch","created","state"}<=columns:
                return True
        history_tables=("dns_recovery_attempts","dns_recovery_fences","dns_recovery_verification")
        for name in history_tables:
            if name not in tables:
                continue
            if tables[name]!="table":
                return True
            columns={row[1].lower() for row in db.execute("PRAGMA table_info("+name+")")}
            if "dispatch" not in columns:
                # Malformed / evidence-only tables remain an integrity quarantine.
                if db.execute("SELECT 1 FROM "+name+" LIMIT 1").fetchone():
                    return True
                continue
            for (dispatch,) in db.execute("SELECT DISTINCT dispatch FROM "+name):
                if not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch) or dispatch not in released:
                    return True
        return False
    except Exception:
        return True
