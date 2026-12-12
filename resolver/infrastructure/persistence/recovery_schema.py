"""Shared recovery reservation schema helpers (infrastructure persistence)."""
from __future__ import annotations


def recovery_reservation_schema(db) -> None:
    db.execute(
        "CREATE TABLE IF NOT EXISTS recovery_multi_gate ("
        "slot INTEGER PRIMARY KEY CHECK(slot=1), plan_id TEXT NOT NULL UNIQUE, "
        "incident TEXT NOT NULL, generation INTEGER NOT NULL, created REAL NOT NULL)"
    )
    db.execute(
        "CREATE TABLE IF NOT EXISTS recovery_reservations ("
        "target TEXT PRIMARY KEY,incident TEXT NOT NULL,generation INTEGER NOT NULL,"
        "dispatch TEXT UNIQUE NOT NULL,created REAL NOT NULL,state TEXT NOT NULL)"
    )
    db.execute(
        "CREATE TABLE IF NOT EXISTS recovery_reservation_history ("
        "seq INTEGER PRIMARY KEY,target TEXT,incident TEXT,generation INTEGER,"
        "dispatch TEXT,state TEXT,observed REAL)"
    )
