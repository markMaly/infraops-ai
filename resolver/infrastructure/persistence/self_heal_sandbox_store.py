"""Durable Phase 6 / INT-003 self-heal sandbox lifecycle store.

Persists run + stage rows transactionally. Does not create a competing event bus —
callers publish via EventStore / SqliteEventBus separately (or same SQLite file).
Physical execution is never recorded as authorized.
"""
from __future__ import annotations

import json
import sqlite3
import time
import uuid
from contextlib import closing
from pathlib import Path
from typing import Any, Mapping, Sequence


_SCHEMA = """
CREATE TABLE IF NOT EXISTS self_heal_sandbox_runs(
    run_id TEXT PRIMARY KEY,
    subject TEXT NOT NULL,
    correlation_id TEXT NOT NULL,
    status TEXT NOT NULL,
    current_stage TEXT NOT NULL,
    physical_writes INTEGER NOT NULL DEFAULT 0,
    execution_authorization INTEGER NOT NULL DEFAULT 0,
    fabricated INTEGER NOT NULL DEFAULT 0,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS self_heal_sandbox_stages(
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    run_id TEXT NOT NULL,
    stage TEXT NOT NULL,
    status TEXT NOT NULL,
    detail_json TEXT NOT NULL,
    observed_at REAL NOT NULL,
    UNIQUE(run_id, stage)
);
CREATE TABLE IF NOT EXISTS self_heal_sandbox_outcomes(
    run_id TEXT PRIMARY KEY,
    verified INTEGER NOT NULL,
    rolled_back INTEGER NOT NULL,
    memory_persisted INTEGER NOT NULL,
    memory_status TEXT NOT NULL,
    reason TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    observed_at REAL NOT NULL
);
"""


class SqliteSelfHealSandboxStore:
    """SQLite-backed sandbox lifecycle persistence."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        self.ensure_schema()

    def ensure_schema(self) -> None:
        with closing(sqlite3.connect(self.path)) as db:
            db.executescript(_SCHEMA)
            db.commit()

    def begin_run(self, *, run_id: str, subject: str, correlation_id: str) -> Mapping[str, object]:
        now = time.time()
        rid = str(run_id or "").strip() or f"hsand_{uuid.uuid4().hex}"
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute(
                    """
                    INSERT INTO self_heal_sandbox_runs(
                        run_id, subject, correlation_id, status, current_stage,
                        physical_writes, execution_authorization, fabricated,
                        created_at, updated_at
                    ) VALUES (?,?,?,?,?,?,?,?,?,?)
                    """,
                    (
                        rid,
                        str(subject),
                        str(correlation_id),
                        "running",
                        "detection",
                        0,
                        0,
                        0,
                        now,
                        now,
                    ),
                )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return {"run_id": rid, "status": "running", "current_stage": "detection"}

    def advance_stage(
        self,
        *,
        run_id: str,
        stage: str,
        status: str,
        detail: Mapping[str, object] | None = None,
    ) -> Mapping[str, object]:
        now = time.time()
        payload = dict(detail or {})
        # Hard clamps — never persist fabricated success or physical auth.
        payload["physical_writes"] = False
        payload["execution_authorization"] = False
        payload["fabricated"] = False
        body = json.dumps(payload, sort_keys=True, separators=(",", ":"))
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute(
                    """
                    INSERT INTO self_heal_sandbox_stages(run_id, stage, status, detail_json, observed_at)
                    VALUES (?,?,?,?,?)
                    ON CONFLICT(run_id, stage) DO UPDATE SET
                        status=excluded.status,
                        detail_json=excluded.detail_json,
                        observed_at=excluded.observed_at
                    """,
                    (run_id, stage, status, body, now),
                )
                run_status = "running"
                if stage == "verified_outcome_memory" and status in {"ok", "unavailable"}:
                    run_status = "completed"
                if status in {"halted", "failed", "blocked"}:
                    run_status = status
                db.execute(
                    """
                    UPDATE self_heal_sandbox_runs
                    SET current_stage=?, status=?, updated_at=?,
                        physical_writes=0, execution_authorization=0, fabricated=0
                    WHERE run_id=?
                    """,
                    (stage, run_status, now, run_id),
                )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return {"run_id": run_id, "stage": stage, "status": status, "persisted": True}

    def record_outcome(
        self,
        *,
        run_id: str,
        verified: bool,
        rolled_back: bool,
        memory_persisted: bool,
        memory_status: str,
        reason: str,
        evidence: Mapping[str, Any] | None = None,
    ) -> Mapping[str, object]:
        now = time.time()
        evidence_body = json.dumps(
            dict(evidence or {}, physical_writes=False, fabricated=False),
            sort_keys=True,
            separators=(",", ":"),
        )
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute(
                    """
                    INSERT INTO self_heal_sandbox_outcomes(
                        run_id, verified, rolled_back, memory_persisted,
                        memory_status, reason, evidence_json, observed_at
                    ) VALUES (?,?,?,?,?,?,?,?)
                    ON CONFLICT(run_id) DO UPDATE SET
                        verified=excluded.verified,
                        rolled_back=excluded.rolled_back,
                        memory_persisted=excluded.memory_persisted,
                        memory_status=excluded.memory_status,
                        reason=excluded.reason,
                        evidence_json=excluded.evidence_json,
                        observed_at=excluded.observed_at
                    """,
                    (
                        run_id,
                        1 if verified else 0,
                        1 if rolled_back else 0,
                        1 if memory_persisted else 0,
                        memory_status,
                        reason,
                        evidence_body,
                        now,
                    ),
                )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return {
            "run_id": run_id,
            "verified": verified,
            "rolled_back": rolled_back,
            "memory_persisted": memory_persisted,
            "memory_status": memory_status,
            "persisted": True,
        }

    def get_run(self, run_id: str) -> Mapping[str, object] | None:
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                """
                SELECT run_id, subject, correlation_id, status, current_stage,
                       physical_writes, execution_authorization, fabricated,
                       created_at, updated_at
                FROM self_heal_sandbox_runs WHERE run_id=?
                """,
                (run_id,),
            ).fetchone()
        if not row:
            return None
        return {
            "run_id": row[0],
            "subject": row[1],
            "correlation_id": row[2],
            "status": row[3],
            "current_stage": row[4],
            "physical_writes": bool(row[5]),
            "execution_authorization": bool(row[6]),
            "fabricated": bool(row[7]),
            "created_at": row[8],
            "updated_at": row[9],
        }

    def list_stages(self, run_id: str) -> Sequence[Mapping[str, object]]:
        with closing(sqlite3.connect(self.path)) as db:
            rows = db.execute(
                """
                SELECT stage, status, detail_json, observed_at
                FROM self_heal_sandbox_stages
                WHERE run_id=?
                ORDER BY seq ASC
                """,
                (run_id,),
            ).fetchall()
        out: list[dict[str, object]] = []
        for stage, status, detail_json, observed_at in rows:
            try:
                detail = json.loads(detail_json)
            except Exception:
                detail = {}
            out.append(
                {
                    "stage": stage,
                    "status": status,
                    "detail": detail,
                    "observed_at": observed_at,
                }
            )
        return tuple(out)

    def get_outcome(self, run_id: str) -> Mapping[str, object] | None:
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                """
                SELECT verified, rolled_back, memory_persisted, memory_status,
                       reason, evidence_json, observed_at
                FROM self_heal_sandbox_outcomes WHERE run_id=?
                """,
                (run_id,),
            ).fetchone()
        if not row:
            return None
        try:
            evidence = json.loads(row[5])
        except Exception:
            evidence = {}
        return {
            "verified": bool(row[0]),
            "rolled_back": bool(row[1]),
            "memory_persisted": bool(row[2]),
            "memory_status": row[3],
            "reason": row[4],
            "evidence": evidence,
            "observed_at": row[6],
        }
