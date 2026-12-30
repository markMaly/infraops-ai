"""Durable Phase 6 / INT-003 self-heal sandbox lifecycle store.

Persists run + stage rows transactionally. Stage persist and EventStore append
share one SQLite transaction when they use the same database file.
Physical execution is never recorded as authorized.
"""
from __future__ import annotations

import json
import math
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
    updated_at REAL NOT NULL,
    lease_until REAL NOT NULL DEFAULT 0,
    lease_owner TEXT NOT NULL DEFAULT '',
    fencing_token INTEGER NOT NULL DEFAULT 0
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
CREATE TABLE IF NOT EXISTS self_heal_sandbox_state(
    run_id TEXT PRIMARY KEY,
    pre_json TEXT NOT NULL,
    current_json TEXT NOT NULL,
    applied INTEGER NOT NULL DEFAULT 0,
    restored INTEGER NOT NULL DEFAULT 0,
    updated_at REAL NOT NULL
);
"""

_TERMINAL = frozenset(
    {"completed", "failed", "rolled_back", "halted", "blocked", "quarantined"}
)
DEFAULT_LEASE_SECONDS = 30.0
DEFAULT_STALE_SECONDS = 30.0


class SqliteSelfHealSandboxStore:
    """SQLite-backed sandbox lifecycle persistence."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        self.ensure_schema()

    def ensure_schema(self) -> None:
        with closing(sqlite3.connect(self.path)) as db:
            try:
                db.executescript("BEGIN IMMEDIATE;\n" + _SCHEMA)
                cols = {
                    row[1]
                    for row in db.execute(
                        "PRAGMA table_info(self_heal_sandbox_runs)"
                    ).fetchall()
                }
                if "lease_until" not in cols:
                    db.execute(
                        "ALTER TABLE self_heal_sandbox_runs "
                        "ADD COLUMN lease_until REAL NOT NULL DEFAULT 0"
                    )
                cols.add("lease_until")
                if "lease_owner" not in cols:
                    db.execute(
                        "ALTER TABLE self_heal_sandbox_runs "
                        "ADD COLUMN lease_owner TEXT NOT NULL DEFAULT ''"
                    )
                cols.add("lease_owner")
                if "fencing_token" not in cols:
                    db.execute(
                        "ALTER TABLE self_heal_sandbox_runs "
                        "ADD COLUMN fencing_token INTEGER NOT NULL DEFAULT 0"
                    )
                db.execute("COMMIT")
            except Exception:
                if db.in_transaction:
                    db.execute("ROLLBACK")
                raise

    @staticmethod
    def _worker_id(value: str) -> str:
        if type(value) is not str or not value.strip() or len(value.strip()) > 128:
            raise ValueError("sandbox_worker_id_invalid")
        return value.strip()

    @staticmethod
    def _lease_seconds(value: float) -> float:
        if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= 3600:
            raise ValueError("sandbox_lease_seconds_invalid")
        return float(value)

    @staticmethod
    def _assert_lease(
        db: sqlite3.Connection, *, run_id: str, worker_id: str,
        fencing_token: int, now: float,
    ) -> None:
        if (type(fencing_token) is not int or fencing_token < 1
                or not db.execute(
                    "SELECT 1 FROM self_heal_sandbox_runs WHERE run_id=? "
                    "AND status='running' AND lease_owner=? AND fencing_token=? AND lease_until>?",
                    (run_id, worker_id, fencing_token, now),
                ).fetchone()):
            raise RuntimeError("sandbox_lease_lost")

    def _same_db(self, event_store: Any | None) -> bool:
        if event_store is None:
            return False
        other = getattr(event_store, "path", None)
        if other is None:
            return False
        try:
            return Path(self.path).resolve() == Path(str(other)).resolve()
        except Exception:
            return str(self.path) == str(other)

    def _clamp_detail(self, detail: Mapping[str, object] | None) -> str:
        payload = dict(detail or {})
        payload["physical_writes"] = False
        payload["execution_authorization"] = False
        payload["fabricated"] = False
        return json.dumps(payload, sort_keys=True, separators=(",", ":"))

    def begin_run(
        self,
        *,
        run_id: str,
        subject: str,
        correlation_id: str,
        worker_id: str,
        lease_seconds: float = DEFAULT_LEASE_SECONDS,
    ) -> Mapping[str, object]:
        owner = self._worker_id(worker_id)
        duration = self._lease_seconds(lease_seconds)
        now = time.time()
        rid = str(run_id or "").strip() or f"hsand_{uuid.uuid4().hex}"
        lease_until = now + duration
        fencing_token = 1
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute(
                    """
                    INSERT INTO self_heal_sandbox_runs(
                        run_id, subject, correlation_id, status, current_stage,
                        physical_writes, execution_authorization, fabricated,
                        created_at, updated_at, lease_until, lease_owner, fencing_token
                    ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)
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
                        lease_until,
                        owner,
                        fencing_token,
                    ),
                )
                db.execute(
                    """
                    INSERT INTO self_heal_sandbox_state(
                        run_id, pre_json, current_json, applied, restored, updated_at
                    ) VALUES (?,?,?,?,?,?)
                    """,
                    (
                        rid,
                        json.dumps({"applied": False, "health": "unknown"}, sort_keys=True),
                        json.dumps({"applied": False, "health": "unknown"}, sort_keys=True),
                        0,
                        0,
                        now,
                    ),
                )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return {"run_id": rid, "status": "running", "current_stage": "detection",
                "worker_id": owner, "fencing_token": fencing_token}

    def claim_run(
        self, *, run_id: str, worker_id: str, lease_seconds: float = DEFAULT_LEASE_SECONDS,
        now: float | None = None,
    ) -> Mapping[str, object]:
        owner = self._worker_id(worker_id)
        duration = self._lease_seconds(lease_seconds)
        if now is not None and (type(now) not in (int, float) or not math.isfinite(now)):
            raise ValueError("sandbox_claim_time_invalid")
        stamp = time.time() if now is None else float(now)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                row = db.execute(
                    "SELECT status, lease_until, fencing_token FROM self_heal_sandbox_runs WHERE run_id=?",
                    (run_id,),
                ).fetchone()
                if row is None or row[0] != "running":
                    raise RuntimeError("sandbox_run_not_claimable")
                if float(row[1]) > stamp:
                    raise RuntimeError("sandbox_lease_held")
                token = int(row[2]) + 1
                updated = db.execute(
                    "UPDATE self_heal_sandbox_runs SET lease_owner=?, fencing_token=?, "
                    "lease_until=?, updated_at=? WHERE run_id=? AND status='running' "
                    "AND lease_until<=? AND fencing_token=?",
                    (owner, token, stamp + duration, stamp, run_id, stamp, row[2]),
                )
                if updated.rowcount != 1:
                    raise RuntimeError("sandbox_lease_claim_conflict")
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return {"run_id": run_id, "worker_id": owner, "fencing_token": token,
                "lease_until": stamp + duration}

    def _write_stage(
        self,
        db: sqlite3.Connection,
        *,
        run_id: str,
        stage: str,
        status: str,
        detail: Mapping[str, object] | None,
        worker_id: str,
        fencing_token: int,
        now: float,
    ) -> None:
        db.execute(
            """
            INSERT INTO self_heal_sandbox_stages(run_id, stage, status, detail_json, observed_at)
            VALUES (?,?,?,?,?)
            ON CONFLICT(run_id, stage) DO UPDATE SET
                status=excluded.status,
                detail_json=excluded.detail_json,
                observed_at=excluded.observed_at
            """,
            (run_id, stage, status, self._clamp_detail(detail), now),
        )
        updated = db.execute(
            """
            UPDATE self_heal_sandbox_runs
            SET current_stage=?, status=?, updated_at=?,
                lease_until=?,
                physical_writes=0, execution_authorization=0, fabricated=0
            WHERE run_id=? AND status='running' AND lease_owner=? AND fencing_token=? AND lease_until>?
            """,
            (
                stage,
                "running",
                now,
                now + DEFAULT_LEASE_SECONDS,
                run_id,
                worker_id,
                fencing_token,
                now,
            ),
        )
        if updated.rowcount != 1:
            raise RuntimeError("sandbox_lease_lost")

    def advance_stage(
        self,
        *,
        run_id: str,
        worker_id: str,
        fencing_token: int,
        stage: str,
        status: str,
        detail: Mapping[str, object] | None = None,
        event: Mapping[str, object] | None = None,
        event_bus: Any | None = None,
        event_store: Any | None = None,
    ) -> Mapping[str, object]:
        now = time.time()
        appended: Mapping[str, Any] | None = None
        if event is not None:
            if event_store is None or not self._same_db(event_store):
                raise RuntimeError("stage_event_atomicity_requires_shared_sqlite")
            if not hasattr(event_store, "append_on_connection"):
                raise RuntimeError("event_store_missing_append_on_connection")
            event_store.ensure_schema()

        owner = self._worker_id(worker_id)

        def write_stage(db: sqlite3.Connection) -> None:
            stamp = time.time()
            self._assert_lease(db, run_id=run_id, worker_id=owner,
                               fencing_token=fencing_token, now=stamp)
            self._write_stage(db, run_id=run_id, stage=stage, status=status,
                              detail=detail, worker_id=owner, fencing_token=fencing_token,
                              now=stamp)

        if event is not None and event_bus is not None:
            if event_bus.store is not event_store or not event_bus.persist_on_publish:
                raise RuntimeError("stage_event_atomicity_requires_shared_sqlite")
            appended = event_bus.publish(event, _admit=write_stage)
            if not appended.get("published") or not appended.get("atomic"):
                raise RuntimeError("stage_publication_failed")
        else:
            with closing(sqlite3.connect(self.path)) as db, db:
                db.execute("BEGIN IMMEDIATE")
                write_stage(db)
                if event is not None:
                    appended = event_store.append_on_connection(db, event)
        result: dict[str, object] = {
            "run_id": run_id,
            "stage": stage,
            "status": status,
            "persisted": True,
            "atomic_event": appended is not None,
        }
        if appended is not None:
            result["event"] = dict(appended)
        return result

    def record_outcome(
        self,
        *,
        run_id: str,
        worker_id: str,
        fencing_token: int,
        verified: bool,
        rolled_back: bool,
        memory_persisted: bool,
        memory_status: str,
        reason: str,
        evidence: Mapping[str, Any] | None = None,
        terminal_status: str | None = None,
    ) -> Mapping[str, object]:
        now = time.time()
        if terminal_status is None:
            if verified:
                terminal_status = "completed"
            elif rolled_back:
                terminal_status = "rolled_back"
            else:
                terminal_status = "failed"
        if terminal_status not in _TERMINAL:
            raise ValueError("terminal_status_invalid")
        evidence_body = json.dumps(
            dict(evidence or {}, physical_writes=False, fabricated=False),
            sort_keys=True,
            separators=(",", ":"),
        )
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                stamp = time.time()
                now = stamp
                owner = self._worker_id(worker_id)
                self._assert_lease(db, run_id=run_id, worker_id=owner,
                                   fencing_token=fencing_token, now=stamp)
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
                db.execute(
                    """
                    UPDATE self_heal_sandbox_runs
                    SET status=?, updated_at=?,
                        physical_writes=0, execution_authorization=0, fabricated=0
                    WHERE run_id=? AND status='running' AND lease_owner=? AND fencing_token=? AND lease_until>?
                    """,
                    (terminal_status, now, run_id, owner, fencing_token, now),
                )
                if db.execute("SELECT changes()").fetchone()[0] != 1:
                    raise RuntimeError("sandbox_lease_lost")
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
            "terminal_status": terminal_status,
            "persisted": True,
        }

    def save_sandbox_state(
        self, *, run_id: str, worker_id: str, fencing_token: int,
        phase: str, state: Mapping[str, object]
    ) -> Mapping[str, object]:
        now = time.time()
        body = json.dumps(dict(state, physical_writes=False), sort_keys=True, separators=(",", ":"))
        applied = 1 if state.get("applied") is True else 0
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                self._assert_lease(db, run_id=run_id, worker_id=self._worker_id(worker_id),
                                   fencing_token=fencing_token, now=time.time())
                row = db.execute(
                    "SELECT pre_json FROM self_heal_sandbox_state WHERE run_id=?",
                    (run_id,),
                ).fetchone()
                pre = row[0] if row else body
                if phase == "pre":
                    pre = body
                    applied = 0
                db.execute(
                    """
                    INSERT INTO self_heal_sandbox_state(
                        run_id, pre_json, current_json, applied, restored, updated_at
                    ) VALUES (?,?,?,?,0,?)
                    ON CONFLICT(run_id) DO UPDATE SET
                        pre_json=CASE WHEN ?='pre' THEN excluded.pre_json ELSE self_heal_sandbox_state.pre_json END,
                        current_json=excluded.current_json,
                        applied=excluded.applied,
                        restored=0,
                        updated_at=excluded.updated_at
                    """,
                    (run_id, pre, body, applied, now, phase),
                )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return {"run_id": run_id, "phase": phase, "applied": bool(applied), "persisted": True}

    def get_sandbox_state(self, run_id: str) -> Mapping[str, object] | None:
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                """
                SELECT pre_json, current_json, applied, restored, updated_at
                FROM self_heal_sandbox_state WHERE run_id=?
                """,
                (run_id,),
            ).fetchone()
        if not row:
            return None
        try:
            pre = json.loads(row[0])
        except Exception:
            pre = {}
        try:
            current = json.loads(row[1])
        except Exception:
            current = {}
        return {
            "pre": pre,
            "current": current,
            "applied": bool(row[2]),
            "restored": bool(row[3]),
            "updated_at": row[4],
        }

    def restore_sandbox_state(
        self, *, run_id: str, worker_id: str, fencing_token: int
    ) -> Mapping[str, object]:
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                now = time.time()
                owner = self._worker_id(worker_id)
                self._assert_lease(db, run_id=run_id, worker_id=owner,
                                   fencing_token=fencing_token, now=now)
                row = db.execute(
                    "SELECT pre_json, applied FROM self_heal_sandbox_state "
                    "WHERE run_id=?",
                    (run_id,),
                ).fetchone()
                if row is None or not row[1]:
                    db.execute("COMMIT")
                    return {
                        "run_id": run_id,
                        "rolled_back": False,
                        "reason": "nothing_to_undo",
                        "sandbox_state_restored": False,
                        "physical_rollback": False,
                    }
                pre = dict(json.loads(row[0]) or {})
                body = json.dumps(pre, sort_keys=True, separators=(",", ":"))
                now = time.time()
                self._assert_lease(db, run_id=run_id, worker_id=owner,
                                   fencing_token=fencing_token, now=now)
                updated = db.execute(
                    """
                    UPDATE self_heal_sandbox_state
                    SET current_json=?, applied=0, restored=1, updated_at=?
                    WHERE run_id=? AND applied=1
                    """,
                    (body, now, run_id),
                )
                if updated.rowcount != 1:
                    raise RuntimeError("sandbox_state_changed")
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        restored = self.get_sandbox_state(run_id) or {}
        return {
            "run_id": run_id,
            "rolled_back": True,
            "reason": "sandbox_state_restored",
            "sandbox_state_restored": True,
            "physical_rollback": False,
            "adapter_undo": False,
            "current": restored.get("current"),
        }

    def list_running(self) -> Sequence[Mapping[str, object]]:
        with closing(sqlite3.connect(self.path)) as db:
            rows = db.execute(
                """
                SELECT run_id, subject, correlation_id, status, current_stage, updated_at, lease_until
                FROM self_heal_sandbox_runs
                WHERE status='running'
                ORDER BY updated_at ASC
                """
            ).fetchall()
        return tuple(
            {
                "run_id": r[0],
                "subject": r[1],
                "correlation_id": r[2],
                "status": r[3],
                "current_stage": r[4],
                "updated_at": r[5],
                "lease_until": r[6],
            }
            for r in rows
        )

    def expire_lease(self, run_id: str, *, lease_until: float = 0.0, updated_at: float | None = None) -> None:
        """Test/ops helper: mark a run stale so reconcile may quarantine it."""
        now = time.time() if updated_at is None else float(updated_at)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute(
                    "UPDATE self_heal_sandbox_runs SET lease_until=?, updated_at=? WHERE run_id=?",
                    (float(lease_until), now, run_id),
                )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise

    def reconcile_orphaned_runs(
        self,
        *,
        stale_after_seconds: float = DEFAULT_STALE_SECONDS,
        now: float | None = None,
    ) -> Mapping[str, object]:
        """Quarantine stale crash-orphaned running runs. Skip in-flight leased runs."""
        if (
            type(stale_after_seconds) not in (int, float)
            or not math.isfinite(stale_after_seconds)
            or stale_after_seconds <= 0
        ):
            raise ValueError("stale_after_seconds_invalid")
        if now is not None and (
            type(now) not in (int, float) or not math.isfinite(now)
        ):
            raise ValueError("reconciliation_time_invalid")
        stamp = time.time() if now is None else float(now)
        reconciled: list[dict[str, object]] = []
        skipped: list[str] = []
        for run in self.list_running():
            run_id = str(run["run_id"])
            if self.get_outcome(run_id) is not None:
                continue
            with closing(sqlite3.connect(self.path)) as db, db:
                db.execute("BEGIN IMMEDIATE")
                claimed = db.execute(
                    "UPDATE self_heal_sandbox_runs SET status='quarantined', updated_at=?, "
                    "fencing_token=fencing_token+1 "
                    "WHERE run_id=? AND status='running' AND lease_until<=? AND updated_at<=? "
                    "AND NOT EXISTS (SELECT 1 FROM self_heal_sandbox_outcomes WHERE run_id=?)",
                    (stamp, run_id, stamp, stamp - stale_after_seconds, run_id),
                )
                if claimed.rowcount != 1:
                    skipped.append(run_id)
                    continue
                restored = db.execute(
                    "UPDATE self_heal_sandbox_state SET current_json=pre_json, applied=0, "
                    "restored=1, updated_at=? WHERE run_id=? AND applied=1",
                    (stamp, run_id),
                ).rowcount == 1
                restore = {"rolled_back": restored, "sandbox_state_restored": restored,
                           "physical_rollback": False, "adapter_undo": False}
                db.execute(
                    "INSERT INTO self_heal_sandbox_outcomes "
                    "(run_id,verified,rolled_back,memory_persisted,memory_status,reason,"
                    "evidence_json,observed_at) VALUES (?,0,?,0,'unavailable',"
                    "'crash_orphan_quarantined',?,?)",
                    (run_id, int(restored), json.dumps({"restore": restore,
                     "current_stage": run.get("current_stage")}), stamp),
                )
            reconciled.append(
                {
                    "run_id": run_id,
                    "status": "quarantined",
                    "rolled_back": bool(restore.get("rolled_back")),
                    "sandbox_state_restored": bool(restore.get("sandbox_state_restored")),
                }
            )
        return {
            "reconciled": len(reconciled),
            "skipped_leased": skipped,
            "runs": reconciled,
            "physical_writes": False,
            "fabricated": False,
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
