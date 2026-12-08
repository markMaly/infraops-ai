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
            if quarantine(db):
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
    """Retained DNS history blocks writes until independently reconciled.

    Even a verified_reserved attempt is not a release record. There is no
    authorized release procedure yet, so any retained execution evidence
    without its reservation is an integrity incident, not an empty slot.
    """
    try:
        tables={name.lower():kind for name,kind in db.execute("SELECT name,type FROM sqlite_master")}
        for name in ("dns_recovery_reservation","dns_recovery_attempts",
                     "dns_recovery_fences","dns_recovery_verification"):
            if name in tables:
                if tables[name]!="table":
                    return True
                if db.execute("SELECT 1 FROM "+name+" LIMIT 1").fetchone():
                    return True
        return False
    except Exception:
        return True
