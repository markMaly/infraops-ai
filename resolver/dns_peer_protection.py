"""Local, isolated DNS recovery reservation. Never grants production authority.

All participants must use the same trusted database. No expiry or automatic
release after ambiguous execution. Not a distributed or host-local fence.
"""
import math
import re
import sqlite3
from contextlib import closing
from .dns_failure_detection import classify


def reserve(database, role, dispatch, enrollment, plain, encrypted, services, *, now):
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
            if db.execute("SELECT 1 FROM dns_recovery_reservation LIMIT 1").fetchone():
                return False
            # Losing the singleton reservation must not erase a consumed
            # dispatch or authorize recovery while an attempt is unresolved.
            tables={name.lower():kind for name,kind in db.execute("SELECT name,type FROM sqlite_master")}
            for name in ("dns_recovery_attempts","dns_recovery_fences"):
                if name in tables:
                    if tables[name]!="table":
                        return False
                    if db.execute("SELECT 1 FROM "+name+" WHERE dispatch=? LIMIT 1",(dispatch,)).fetchone():
                        return False
            if "dns_recovery_attempts" in tables and db.execute(
                "SELECT 1 FROM dns_recovery_attempts WHERE state IS NULL OR state NOT IN ('verified_reserved') LIMIT 1"
            ).fetchone():
                return False
            # A fence without the corresponding verified attempt is ambiguous.
            if "dns_recovery_fences" in tables:
                if "dns_recovery_attempts" not in tables:
                    if db.execute("SELECT 1 FROM dns_recovery_fences LIMIT 1").fetchone():
                        return False
                elif db.execute("""SELECT 1 FROM dns_recovery_fences f
                    LEFT JOIN dns_recovery_attempts a ON a.dispatch=f.dispatch AND a.role=f.role
                    WHERE a.dispatch IS NULL LIMIT 1""").fetchone():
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
    """Existing reservation blocks further recovery; malformed schema fails closed."""
    try:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='dns_recovery_reservation'").fetchone():
            return False
        return db.execute("SELECT 1 FROM dns_recovery_reservation LIMIT 1").fetchone() is not None
    except Exception:
        return True
