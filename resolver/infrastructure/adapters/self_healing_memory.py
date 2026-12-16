"""Durable heal outcome memory adapter (INT-003) — sandbox-local ledger.

Does not claim Phase 4 ``jarvis-memory-v1`` when that module is absent.
Never invents verified=true; persists the caller-supplied verification result only.
"""
from __future__ import annotations

import sqlite3
import time
import uuid
from contextlib import closing
from pathlib import Path
from typing import Mapping


_SCHEMA = """
CREATE TABLE IF NOT EXISTS self_heal_outcome_memory(
    id TEXT PRIMARY KEY,
    plan_id TEXT NOT NULL,
    fingerprint TEXT,
    verified INTEGER NOT NULL,
    reason TEXT NOT NULL,
    observed_at REAL NOT NULL,
    fabricated INTEGER NOT NULL DEFAULT 0
);
"""


class SqliteHealOutcomeMemoryPort:
    """Persists verified/failed heal outcomes; fabricated always false."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        with closing(sqlite3.connect(self.path)) as db:
            db.executescript(_SCHEMA)
            db.commit()

    def record_verified_outcome(
        self,
        *,
        plan_id: str,
        verified: bool,
        reason: str,
        fingerprint: str | None = None,
    ) -> Mapping[str, object]:
        rid = f"hout_{uuid.uuid4().hex}"
        now = time.time()
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute(
                    """
                    INSERT INTO self_heal_outcome_memory(
                        id, plan_id, fingerprint, verified, reason, observed_at, fabricated
                    ) VALUES (?,?,?,?,?,?,0)
                    """,
                    (rid, plan_id, fingerprint, 1 if verified else 0, reason, now),
                )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return {
            "status": "IMPLEMENTED",
            "reason": "sandbox_outcome_memory_persisted",
            "id": rid,
            "plan_id": plan_id,
            "verified": verified,
            "outcome_reason": reason,
            "fingerprint": fingerprint,
            "physical_writes": False,
            "persisted": True,
            "fabricated": False,
        }

    def count(self) -> int:
        with closing(sqlite3.connect(self.path)) as db:
            return int(db.execute("SELECT COUNT(*) FROM self_heal_outcome_memory").fetchone()[0])
