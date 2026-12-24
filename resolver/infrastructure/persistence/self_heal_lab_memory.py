"""Durable lab incident memory, recurrence ledger, and heal budget.

Sandbox-local persistence for disposable-lab self-healing. Not Phase 4
``jarvis-memory-v1``. Never fabricates verified outcomes.
"""
from __future__ import annotations

import json
import sqlite3
import time
import uuid
from contextlib import closing
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from resolver.application.ports.self_healing import HealIncidentClaimConflict
from resolver.domain.contracts.self_healing import HealBudgetState


_SCHEMA = """
CREATE TABLE IF NOT EXISTS self_heal_lab_incidents(
    id TEXT PRIMARY KEY,
    fingerprint TEXT NOT NULL,
    subject TEXT NOT NULL,
    scenario TEXT NOT NULL,
    observation_id TEXT NOT NULL,
    idempotency_key TEXT NOT NULL UNIQUE,
    status TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0,
    rolled_back INTEGER NOT NULL DEFAULT 0,
    recurrence_of TEXT,
    recurrence_count INTEGER NOT NULL DEFAULT 1,
    evidence_json TEXT NOT NULL,
    detected_at REAL NOT NULL,
    resolved_at REAL,
    fabricated INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS self_heal_lab_event_receipts(
    idempotency_key TEXT PRIMARY KEY,
    incident_id TEXT NOT NULL,
    received_at REAL NOT NULL,
    deliveries INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS self_heal_lab_budget(
    subject TEXT NOT NULL,
    attempted_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_lab_incidents_fingerprint
    ON self_heal_lab_incidents(fingerprint, detected_at);
CREATE INDEX IF NOT EXISTS idx_lab_budget_subject
    ON self_heal_lab_budget(subject, attempted_at);
"""


class SqliteHealLabIncidentMemory:
    """Persists incident outcomes and detects recurrence from prior fingerprints."""

    def __init__(self, path: str | Path):
        self.path = str(path)
        with closing(sqlite3.connect(self.path)) as db:
            db.executescript(_SCHEMA)
            db.commit()

    def find_open(self, fingerprint: str) -> Mapping[str, Any] | None:
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                """
                SELECT id, fingerprint, subject, scenario, status, recurrence_count, detected_at
                FROM self_heal_lab_incidents
                WHERE fingerprint=? AND status IN ('open','in_progress')
                ORDER BY detected_at DESC LIMIT 1
                """,
                (fingerprint,),
            ).fetchone()
        if row is None:
            return None
        return {
            "id": row[0],
            "fingerprint": row[1],
            "subject": row[2],
            "scenario": row[3],
            "status": row[4],
            "recurrence_count": row[5],
            "detected_at": row[6],
        }

    def prior_resolved(self, fingerprint: str) -> Sequence[Mapping[str, Any]]:
        with closing(sqlite3.connect(self.path)) as db:
            rows = db.execute(
                """
                SELECT id, status, verified, rolled_back, resolved_at, recurrence_count
                FROM self_heal_lab_incidents
                WHERE fingerprint=? AND status IN ('resolved','failed','rolled_back')
                ORDER BY detected_at ASC
                """,
                (fingerprint,),
            ).fetchall()
        return tuple(
            {
                "id": r[0],
                "status": r[1],
                "verified": bool(r[2]),
                "rolled_back": bool(r[3]),
                "resolved_at": r[4],
                "recurrence_count": r[5],
            }
            for r in rows
        )

    def receipt(self, idempotency_key: str) -> Mapping[str, Any] | None:
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                """
                SELECT idempotency_key, incident_id, received_at, deliveries
                FROM self_heal_lab_event_receipts WHERE idempotency_key=?
                """,
                (idempotency_key,),
            ).fetchone()
        if row is None:
            return None
        return {
            "idempotency_key": row[0],
            "incident_id": row[1],
            "received_at": row[2],
            "deliveries": row[3],
        }

    def reconcile_delivery(self, *, idempotency_key: str, incident_id: str,
                           fingerprint: str) -> Mapping[str, Any] | None:
        """Recover committed lifecycle evidence only. Never replay a command."""
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            incident = db.execute(
                "SELECT subject, observation_id, status FROM self_heal_lab_incidents "
                "WHERE id=? AND idempotency_key=? AND fingerprint=?",
                (incident_id, idempotency_key, fingerprint),
            ).fetchone()
            if incident is None:
                raise HealIncidentClaimConflict(idempotency_key)
            if incident[2] == "open":
                rows = db.execute(
                    "SELECT r.run_id,r.status,o.verified,o.rolled_back,o.memory_persisted,"
                    "o.evidence_json FROM self_heal_sandbox_runs r LEFT JOIN "
                    "self_heal_sandbox_outcomes o ON r.run_id=o.run_id "
                    "WHERE r.subject=? AND r.correlation_id=?", incident[:2],
                ).fetchall()
                if len(rows) == 1:
                    run, status, verified, rolled, persisted, evidence = rows[0]
                    terminal = None
                    if (status == "completed" and verified == 1 and persisted == 1
                            and rolled == 0 and json.loads(evidence).get("verify_id")):
                        proof = db.execute(
                            "SELECT detail_json FROM self_heal_sandbox_stages "
                            "WHERE run_id=? AND stage='independent_verification' AND status='ok'",
                            (run,),
                        ).fetchone()
                        detail = json.loads(proof[0]) if proof else {}
                        if (detail.get("verified") is True
                                and detail.get("command_ok_ignored") is True
                                and detail.get("independent_evidence") is True
                                and detail.get("verify_id") == json.loads(evidence)["verify_id"]):
                            terminal = "resolved"
                    elif status in ("failed", "blocked", "halted", "rolled_back") and verified == 0:
                        terminal = "rolled_back" if rolled else "failed"
                    if terminal:
                        db.execute(
                            "UPDATE self_heal_lab_incidents SET status=?, verified=?, rolled_back=?, "
                            "resolved_at=?, evidence_json=? WHERE id=? AND status='open'",
                            (terminal, verified, rolled, time.time(),
                             json.dumps({"run_id": run, "reconciled": True}), incident_id),
                        )
        return self.get(incident_id)

    def record_delivery(self, *, idempotency_key: str, incident_id: str) -> Mapping[str, Any]:
        now = time.time()
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                existing = db.execute(
                    "SELECT incident_id, deliveries FROM self_heal_lab_event_receipts WHERE idempotency_key=?",
                    (idempotency_key,),
                ).fetchone()
                if existing is None:
                    db.execute(
                        """
                        INSERT INTO self_heal_lab_event_receipts(
                            idempotency_key, incident_id, received_at, deliveries
                        ) VALUES (?,?,?,1)
                        """,
                        (idempotency_key, incident_id, now),
                    )
                    deliveries = 1
                    duplicate = False
                    bound_id = incident_id
                else:
                    deliveries = int(existing[1]) + 1
                    db.execute(
                        "UPDATE self_heal_lab_event_receipts SET deliveries=? WHERE idempotency_key=?",
                        (deliveries, idempotency_key),
                    )
                    duplicate = True
                    bound_id = str(existing[0])
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return {
            "idempotency_key": idempotency_key,
            "incident_id": bound_id,
            "deliveries": deliveries,
            "duplicate": duplicate,
        }

    def open_incident(
        self,
        *,
        fingerprint: str,
        subject: str,
        scenario: str,
        observation_id: str,
        idempotency_key: str,
        evidence: Mapping[str, Any] | None = None,
        claim_delivery: bool = False,
        event_factory: Callable[[str], Mapping[str, Any]] | None = None,
        event_bus: Any = None,
    ) -> Mapping[str, Any]:
        if not idempotency_key.strip():
            raise ValueError("empty_delivery_key")
        incident_id = f"hinc_{uuid.uuid4().hex}"
        now = time.time()
        payload = dict(evidence or {})
        payload["fabricated"] = False
        payload["physical_writes"] = False

        recurrence_of = None
        recurrence_count = 1

        def insert(db: sqlite3.Connection) -> None:
            nonlocal recurrence_of, recurrence_count
            prior = db.execute(
                "SELECT id, recurrence_count FROM self_heal_lab_incidents "
                "WHERE fingerprint=? AND status IN ('resolved','failed','rolled_back') "
                "ORDER BY detected_at DESC, rowid DESC LIMIT 1", (fingerprint,),
            ).fetchone()
            if prior:
                recurrence_of, recurrence_count = prior[0], prior[1] + 1
            db.execute(
                """
                INSERT INTO self_heal_lab_incidents(
                    id, fingerprint, subject, scenario, observation_id, idempotency_key,
                    status, verified, rolled_back, recurrence_of, recurrence_count,
                    evidence_json, detected_at, resolved_at, fabricated
                ) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,0)
                """,
                (
                    incident_id,
                    fingerprint,
                    subject,
                    scenario,
                    observation_id,
                    idempotency_key,
                    "open",
                    0,
                    0,
                    recurrence_of,
                    recurrence_count,
                    json.dumps(payload, sort_keys=True, separators=(",", ":")),
                    now,
                    None,
                ),
            )
            if claim_delivery:
                db.execute(
                    "INSERT INTO self_heal_lab_event_receipts "
                    "(idempotency_key, incident_id, received_at, deliveries) VALUES (?,?,?,1)",
                    (idempotency_key, incident_id, now),
                )

        publication = {}
        try:
            if event_factory is None:
                with closing(sqlite3.connect(self.path)) as db, db:
                    db.execute("BEGIN IMMEDIATE")
                    insert(db)
            else:
                if (not claim_delivery or event_bus is None
                        or event_bus.bus_path.resolve() != Path(self.path).resolve()):
                    raise RuntimeError("shared_incident_database_required")
                event = event_factory(incident_id)
                if (event.get("correlation_id") != incident_id
                        or event.get("subject") != subject
                        or event.get("idempotency_key") != idempotency_key):
                    raise ValueError("incident_event_identity_mismatch")
                publication = event_bus.publish(event, _admit=insert)
                if not publication.get("published") or not publication.get("atomic"):
                    raise RuntimeError("heal_detection_publish_failed")
        except sqlite3.IntegrityError as exc:
            if claim_delivery and self.receipt(idempotency_key) is not None:
                raise HealIncidentClaimConflict(idempotency_key) from exc
            raise
        return {
            "id": incident_id,
            "fingerprint": fingerprint,
            "subject": subject,
            "scenario": scenario,
            "status": "open",
            "recurrence": recurrence_of is not None,
            "publication": publication,
            "recurrence_of": recurrence_of,
            "recurrence_count": recurrence_count,
            "detected_at": now,
            "fabricated": False,
        }

    def resolve_incident(
        self,
        *,
        incident_id: str,
        verified: bool,
        rolled_back: bool,
        status: str,
        evidence: Mapping[str, Any] | None = None,
    ) -> Mapping[str, Any]:
        if status != ("resolved" if verified else "rolled_back" if rolled_back else "failed"):
            raise ValueError("invalid_incident_outcome")
        now = time.time()
        payload = dict(evidence or {})
        payload["fabricated"] = False
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute(
                    """
                    UPDATE self_heal_lab_incidents
                    SET status=?, verified=?, rolled_back=?, resolved_at=?, evidence_json=?
                    WHERE id=? AND status='open'
                    """,
                    (
                        status,
                        1 if verified else 0,
                        1 if rolled_back else 0,
                        now,
                        json.dumps(payload, sort_keys=True, separators=(",", ":")),
                        incident_id,
                    ),
                )
                if db.execute("SELECT changes()").fetchone()[0] != 1:
                    raise ValueError("incident_not_open")
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return {
            "id": incident_id,
            "status": status,
            "verified": bool(verified),
            "rolled_back": bool(rolled_back),
            "resolved_at": now,
            "fabricated": False,
        }

    def get(self, incident_id: str) -> Mapping[str, Any] | None:
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute(
                """
                SELECT id, fingerprint, subject, scenario, status, verified, rolled_back,
                       recurrence_of, recurrence_count, detected_at, resolved_at
                FROM self_heal_lab_incidents WHERE id=?
                """,
                (incident_id,),
            ).fetchone()
        if row is None:
            return None
        return {
            "id": row[0],
            "fingerprint": row[1],
            "subject": row[2],
            "scenario": row[3],
            "status": row[4],
            "verified": bool(row[5]),
            "rolled_back": bool(row[6]),
            "recurrence_of": row[7],
            "recurrence_count": row[8],
            "detected_at": row[9],
            "resolved_at": row[10],
        }


class SqliteHealBudgetPort:
    """Durable heal budget/cooldown. Fail closed when exhausted."""

    def __init__(
        self,
        path: str | Path,
        *,
        budget_per_hour: int = 8,
        cooldown_seconds: float = 0.0,
    ):
        self.path = str(path)
        self.budget_per_hour = int(budget_per_hour)
        self.cooldown_seconds = float(cooldown_seconds)
        with closing(sqlite3.connect(self.path)) as db:
            db.executescript(_SCHEMA)
            db.commit()

    def budget_for(self, subject: str, *, now: float | None = None) -> HealBudgetState:
        now_ts = time.time() if now is None else float(now)
        with closing(sqlite3.connect(self.path)) as db:
            rows = db.execute(
                "SELECT attempted_at FROM self_heal_lab_budget WHERE subject=? AND attempted_at>=?",
                (subject, now_ts - 3600.0),
            ).fetchall()
        stamps = [float(r[0]) for r in rows]
        remaining = max(0, self.budget_per_hour - len(stamps))
        last = max(stamps) if stamps else None
        cooldown_ok = last is None or (now_ts - last) >= self.cooldown_seconds
        return HealBudgetState(
            subject=subject,
            budget_remaining=remaining,
            cooldown_ok=cooldown_ok,
            window_seconds=3600,
            observed_at=now_ts,
        )

    def reserve_attempt(self, subject: str) -> bool:
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            now = time.time()
            used, last = db.execute(
                "SELECT COUNT(CASE WHEN attempted_at>=? THEN 1 END), MAX(attempted_at) "
                "FROM self_heal_lab_budget WHERE subject=?", (now - 3600, subject),
            ).fetchone()
            if used >= self.budget_per_hour or (last is not None and now - last < self.cooldown_seconds):
                return False
            db.execute("INSERT INTO self_heal_lab_budget(subject, attempted_at) VALUES (?,?)",
                       (subject, now))
            return True

    def record_attempt(self, subject: str, *, now: float | None = None) -> HealBudgetState:
        now_ts = time.time() if now is None else float(now)
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                db.execute(
                    "INSERT INTO self_heal_lab_budget(subject, attempted_at) VALUES (?,?)",
                    (subject, now_ts),
                )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return self.budget_for(subject, now=now_ts)
