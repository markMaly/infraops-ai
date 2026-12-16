"""SQLite persistence for JARVIS 3.0 Phase 7 DR/HA (advisory-only).

INT-005: state mutations and event outbox rows share one ``BEGIN IMMEDIATE``
transaction. The local ``jarvis_dr_outbox`` table is a transactional outbox that
feeds the sole EDA bus — not a competing bus. Physical failover / production
restore never authorized. Corrupt or authority-tainted rows fail closed.
"""
from __future__ import annotations

import json
import sqlite3
import time
from contextlib import closing
from dataclasses import asdict
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence, TypeVar

from resolver.domain.contracts.disaster_recovery import (
    DR_SCHEMA_VERSION,
    BackupArtifact,
    DrFailure,
    DrRunbookBinding,
    FailoverPlan,
    HaHealthProjection,
    RestoreRehearsalReport,
    SiteAgentPosture,
)
from resolver.domain.contracts.events import InfrastructureEvent

T = TypeVar("T")

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS jarvis_dr_backup_artifacts (
    id TEXT PRIMARY KEY,
    artifact_id TEXT NOT NULL UNIQUE,
    payload TEXT NOT NULL,
    created_at REAL NOT NULL,
    schema_version TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_jarvis_dr_backup_created
    ON jarvis_dr_backup_artifacts(created_at DESC);

CREATE TABLE IF NOT EXISTS jarvis_dr_rehearsals (
    id TEXT PRIMARY KEY,
    rehearsal_id TEXT NOT NULL UNIQUE,
    artifact_id TEXT NOT NULL,
    payload TEXT NOT NULL,
    observed_at REAL NOT NULL,
    schema_version TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_jarvis_dr_rehearsals_observed
    ON jarvis_dr_rehearsals(observed_at DESC);

CREATE TABLE IF NOT EXISTS jarvis_dr_failover_plans (
    id TEXT PRIMARY KEY,
    plan_id TEXT NOT NULL UNIQUE,
    payload TEXT NOT NULL,
    observed_at REAL NOT NULL,
    schema_version TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS jarvis_dr_ha_projections (
    id TEXT PRIMARY KEY,
    control_plane_id TEXT NOT NULL,
    payload TEXT NOT NULL,
    observed_at REAL NOT NULL,
    schema_version TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_jarvis_dr_ha_observed
    ON jarvis_dr_ha_projections(observed_at DESC);

CREATE TABLE IF NOT EXISTS jarvis_dr_runbook_bindings (
    id TEXT PRIMARY KEY,
    runbook_id TEXT NOT NULL UNIQUE,
    payload TEXT NOT NULL,
    observed_at REAL NOT NULL,
    schema_version TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS jarvis_dr_site_agent_posture (
    id TEXT PRIMARY KEY,
    agent_id TEXT NOT NULL UNIQUE,
    payload TEXT NOT NULL,
    observed_at REAL NOT NULL,
    schema_version TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS jarvis_dr_outbox (
    outbox_id INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id TEXT NOT NULL UNIQUE,
    event_type TEXT NOT NULL,
    subject TEXT NOT NULL,
    body TEXT NOT NULL,
    created_at REAL NOT NULL,
    status TEXT NOT NULL CHECK(status IN ('pending','published','failed')),
    schema_version TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_jarvis_dr_outbox_drain
    ON jarvis_dr_outbox(status, outbox_id);
"""


def _encode(record: Any) -> str:
    return json.dumps(asdict(record), separators=(",", ":"), sort_keys=True)


def _encode_event(event: Mapping[str, Any]) -> str:
    return json.dumps(dict(event), separators=(",", ":"), sort_keys=True, default=str)


def _decode(cls: type, payload: str) -> Any | None:
    try:
        raw = json.loads(payload)
    except (TypeError, json.JSONDecodeError):
        return None
    if not isinstance(raw, dict):
        return None
    if raw.get("schema_version") != DR_SCHEMA_VERSION:
        return None
    if raw.get("authority") not in (None, "none"):
        return None
    if raw.get("authorizes_physical_execution") is True:
        return None
    if raw.get("claims_dr_ready") is True:
        return None
    if raw.get("production_authorized") is True:
        return None
    if raw.get("failover_enabled") is True:
        return None
    if raw.get("ha_complete") is True:
        return None
    if raw.get("write_authority") is True:
        return None
    if raw.get("command_receiver_enabled") is True:
        return None
    try:
        failure = raw.get("failure")
        if isinstance(failure, dict):
            raw = dict(raw)
            raw["failure"] = DrFailure(**failure)
        for key in ("evidence_ids", "missing_capabilities"):
            if key in raw and isinstance(raw[key], list):
                raw[key] = tuple(raw[key])
        return cls(**raw)
    except (TypeError, ValueError):
        return None


def _decode_event(payload: str) -> InfrastructureEvent | None:
    try:
        raw = json.loads(payload)
    except (TypeError, json.JSONDecodeError):
        return None
    if not isinstance(raw, dict):
        return None
    if raw.get("authority") not in (None, "none"):
        return None
    return raw  # type: ignore[return-value]


class SqliteDisasterRecoveryStore:
    """Durable Phase 7 DR/HA store with transactional outbox. Advisory-only."""

    def __init__(self, database: str | Path):
        self.database = str(database)

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.database)
        conn.row_factory = sqlite3.Row
        return conn

    def ensure_schema(self) -> None:
        with closing(self._connect()) as db:
            db.executescript(_SCHEMA_SQL)
            db.commit()

    def _insert_outbox_rows(
        self, db: sqlite3.Connection, events: Sequence[InfrastructureEvent]
    ) -> None:
        now = time.time()
        for event in events:
            if not isinstance(event, Mapping):
                raise ValueError("outbox_event_invalid")
            if event.get("authority") not in (None, "none"):
                raise ValueError("outbox_authority_must_be_none")
            event_id = str(event.get("event_id") or "").strip()
            if not event_id:
                raise ValueError("outbox_event_id_required")
            event_type = str(event.get("type") or "").strip()
            subject = str(event.get("subject") or "").strip()
            if not event_type or not subject:
                raise ValueError("outbox_event_fields_required")
            db.execute(
                """
                INSERT INTO jarvis_dr_outbox(
                    event_id, event_type, subject, body, created_at, status, schema_version
                ) VALUES (?, ?, ?, ?, ?, 'pending', ?)
                """,
                (
                    event_id,
                    event_type,
                    subject,
                    _encode_event(event),
                    now,
                    str(event.get("schema_version") or DR_SCHEMA_VERSION),
                ),
            )

    def _run_uow(
        self,
        *,
        apply_state: Callable[[sqlite3.Connection], T],
        events: Sequence[InfrastructureEvent],
        _fail_after_state: bool = False,
    ) -> T:
        """Apply state + enqueue outbox in one transaction (INT-005)."""
        self.ensure_schema()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                result = apply_state(db)
                if _fail_after_state:
                    raise RuntimeError("injected_crash_after_state_before_outbox")
                self._insert_outbox_rows(db, events)
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return result

    # --- atomic writers ----------------------------------------------------

    def record_backup_with_outbox(
        self,
        artifact: BackupArtifact,
        events: Sequence[InfrastructureEvent],
        *,
        _fail_after_state: bool = False,
    ) -> BackupArtifact:
        if artifact.authority != "none" or artifact.authorizes_physical_execution:
            raise ValueError("dr_physical_execution_forbidden")
        if artifact.claims_dr_ready:
            raise ValueError("backup_cannot_claim_dr_ready")

        def apply(db: sqlite3.Connection) -> BackupArtifact:
            db.execute(
                """
                INSERT INTO jarvis_dr_backup_artifacts
                    (id, artifact_id, payload, created_at, schema_version)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(artifact_id) DO UPDATE SET
                    id=excluded.id,
                    payload=excluded.payload,
                    created_at=excluded.created_at,
                    schema_version=excluded.schema_version
                """,
                (
                    artifact.id,
                    artifact.artifact_id,
                    _encode(artifact),
                    artifact.created_at,
                    artifact.schema_version,
                ),
            )
            return artifact

        return self._run_uow(
            apply_state=apply, events=events, _fail_after_state=_fail_after_state
        )

    def record_rehearsal_with_outbox(
        self,
        report: RestoreRehearsalReport,
        events: Sequence[InfrastructureEvent],
        *,
        _fail_after_state: bool = False,
    ) -> RestoreRehearsalReport:
        if report.production_authorized or report.authorizes_physical_execution:
            raise ValueError("rehearsal_production_authorization_forbidden")

        def apply(db: sqlite3.Connection) -> RestoreRehearsalReport:
            db.execute(
                """
                INSERT INTO jarvis_dr_rehearsals
                    (id, rehearsal_id, artifact_id, payload, observed_at, schema_version)
                VALUES (?, ?, ?, ?, ?, ?)
                ON CONFLICT(rehearsal_id) DO UPDATE SET
                    id=excluded.id,
                    artifact_id=excluded.artifact_id,
                    payload=excluded.payload,
                    observed_at=excluded.observed_at,
                    schema_version=excluded.schema_version
                """,
                (
                    report.id,
                    report.rehearsal_id,
                    report.artifact_id,
                    _encode(report),
                    report.observed_at,
                    report.schema_version,
                ),
            )
            return report

        return self._run_uow(
            apply_state=apply, events=events, _fail_after_state=_fail_after_state
        )

    def record_plan_with_outbox(
        self,
        plan: FailoverPlan,
        events: Sequence[InfrastructureEvent],
        *,
        _fail_after_state: bool = False,
    ) -> FailoverPlan:
        if plan.failover_enabled or plan.authorizes_physical_execution:
            raise ValueError("physical_failover_must_stay_disabled")

        def apply(db: sqlite3.Connection) -> FailoverPlan:
            db.execute(
                """
                INSERT INTO jarvis_dr_failover_plans
                    (id, plan_id, payload, observed_at, schema_version)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(plan_id) DO UPDATE SET
                    id=excluded.id,
                    payload=excluded.payload,
                    observed_at=excluded.observed_at,
                    schema_version=excluded.schema_version
                """,
                (plan.id, plan.plan_id, _encode(plan), plan.observed_at, plan.schema_version),
            )
            return plan

        return self._run_uow(
            apply_state=apply, events=events, _fail_after_state=_fail_after_state
        )

    def record_projection_with_outbox(
        self,
        projection: HaHealthProjection,
        events: Sequence[InfrastructureEvent],
        *,
        _fail_after_state: bool = False,
    ) -> HaHealthProjection:
        if projection.ha_complete or projection.authorizes_physical_execution:
            raise ValueError("ha_complete_forbidden_without_acceptance")

        def apply(db: sqlite3.Connection) -> HaHealthProjection:
            db.execute(
                """
                INSERT INTO jarvis_dr_ha_projections
                    (id, control_plane_id, payload, observed_at, schema_version)
                VALUES (?, ?, ?, ?, ?)
                """,
                (
                    projection.id,
                    projection.control_plane_id,
                    _encode(projection),
                    projection.observed_at,
                    projection.schema_version,
                ),
            )
            return projection

        return self._run_uow(
            apply_state=apply, events=events, _fail_after_state=_fail_after_state
        )

    def record_binding_with_outbox(
        self,
        binding: DrRunbookBinding,
        events: Sequence[InfrastructureEvent],
        *,
        _fail_after_state: bool = False,
    ) -> DrRunbookBinding:
        if binding.authorizes_physical_execution:
            raise ValueError("dr_physical_execution_forbidden")

        def apply(db: sqlite3.Connection) -> DrRunbookBinding:
            db.execute(
                """
                INSERT INTO jarvis_dr_runbook_bindings
                    (id, runbook_id, payload, observed_at, schema_version)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(runbook_id) DO UPDATE SET
                    id=excluded.id,
                    payload=excluded.payload,
                    observed_at=excluded.observed_at,
                    schema_version=excluded.schema_version
                """,
                (
                    binding.id,
                    binding.runbook_id,
                    _encode(binding),
                    binding.observed_at,
                    binding.schema_version,
                ),
            )
            return binding

        return self._run_uow(
            apply_state=apply, events=events, _fail_after_state=_fail_after_state
        )

    def record_posture_with_outbox(
        self,
        posture: SiteAgentPosture,
        events: Sequence[InfrastructureEvent],
        *,
        _fail_after_state: bool = False,
    ) -> SiteAgentPosture:
        if posture.write_authority or posture.command_receiver_enabled:
            raise ValueError("site_agent_write_authority_forbidden")

        def apply(db: sqlite3.Connection) -> SiteAgentPosture:
            db.execute(
                """
                INSERT INTO jarvis_dr_site_agent_posture
                    (id, agent_id, payload, observed_at, schema_version)
                VALUES (?, ?, ?, ?, ?)
                ON CONFLICT(agent_id) DO UPDATE SET
                    id=excluded.id,
                    payload=excluded.payload,
                    observed_at=excluded.observed_at,
                    schema_version=excluded.schema_version
                """,
                (
                    posture.id,
                    posture.agent_id,
                    _encode(posture),
                    posture.observed_at,
                    posture.schema_version,
                ),
            )
            return posture

        return self._run_uow(
            apply_state=apply, events=events, _fail_after_state=_fail_after_state
        )

    def enqueue_outbox_only(
        self,
        events: Sequence[InfrastructureEvent],
        *,
        _fail_before_commit: bool = False,
    ) -> Sequence[InfrastructureEvent]:
        """Durable enqueue without state mutation (e.g. physical-failover block)."""
        self.ensure_schema()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                self._insert_outbox_rows(db, events)
                if _fail_before_commit:
                    raise RuntimeError("injected_crash_before_outbox_commit")
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return tuple(events)

    def list_pending_outbox(self, *, limit: int = 100) -> Sequence[InfrastructureEvent]:
        limit = max(1, min(int(limit), 500))
        self.ensure_schema()
        with closing(self._connect()) as db:
            rows = db.execute(
                """
                SELECT body FROM jarvis_dr_outbox
                WHERE status='pending'
                ORDER BY outbox_id ASC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
        out: list[InfrastructureEvent] = []
        for row in rows:
            event = _decode_event(row["body"])
            if event is not None:
                out.append(event)
        return out

    def outbox_status_counts(self) -> Mapping[str, int]:
        self.ensure_schema()
        with closing(self._connect()) as db:
            rows = db.execute(
                "SELECT status, COUNT(*) AS n FROM jarvis_dr_outbox GROUP BY status"
            ).fetchall()
        return {str(row["status"]): int(row["n"]) for row in rows}

    def mark_outbox_published(self, event_ids: Sequence[str]) -> int:
        if not event_ids:
            return 0
        self.ensure_schema()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            updated = 0
            for event_id in event_ids:
                cur = db.execute(
                    """
                    UPDATE jarvis_dr_outbox
                    SET status='published'
                    WHERE event_id=? AND status='pending'
                    """,
                    (str(event_id),),
                )
                updated += int(cur.rowcount or 0)
            db.execute("COMMIT")
        return updated

    def publish_pending_to_bus(self, bus: Any, *, max_batch: int = 100) -> Mapping[str, Any]:
        """Drain local outbox onto the sole EDA EventBusPort (at-least-once)."""
        pending = self.list_pending_outbox(limit=max_batch)
        published = 0
        failed = 0
        ids: list[str] = []
        for event in pending:
            result = bus.publish(event)
            if isinstance(result, Mapping) and result.get("ok") is True:
                published += 1
                ids.append(str(event.get("event_id")))
            else:
                failed += 1
        marked = self.mark_outbox_published(ids)
        return {
            "ok": failed == 0,
            "attempted": len(pending),
            "published": published,
            "failed": failed,
            "marked": marked,
            "second_bus": False,
        }

    # --- legacy single-table writers (still atomic per row; prefer *_with_outbox)

    def record_backup(self, artifact: BackupArtifact) -> BackupArtifact:
        return self.record_backup_with_outbox(artifact, ())

    def get_backup(self, artifact_id: str) -> BackupArtifact | None:
        self.ensure_schema()
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT payload FROM jarvis_dr_backup_artifacts WHERE artifact_id=?",
                (artifact_id,),
            ).fetchone()
        if not row:
            return None
        return _decode(BackupArtifact, row["payload"])

    def list_backups(self, *, limit: int = 50) -> Sequence[BackupArtifact]:
        limit = max(1, min(int(limit), 200))
        self.ensure_schema()
        with closing(self._connect()) as db:
            rows = db.execute(
                """
                SELECT payload FROM jarvis_dr_backup_artifacts
                ORDER BY created_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        out: list[BackupArtifact] = []
        for row in rows:
            item = _decode(BackupArtifact, row["payload"])
            if item is not None:
                out.append(item)
        return out

    def record_rehearsal(self, report: RestoreRehearsalReport) -> RestoreRehearsalReport:
        return self.record_rehearsal_with_outbox(report, ())

    def list_rehearsals(self, *, limit: int = 50) -> Sequence[RestoreRehearsalReport]:
        limit = max(1, min(int(limit), 200))
        self.ensure_schema()
        with closing(self._connect()) as db:
            rows = db.execute(
                """
                SELECT payload FROM jarvis_dr_rehearsals
                ORDER BY observed_at DESC LIMIT ?
                """,
                (limit,),
            ).fetchall()
        out: list[RestoreRehearsalReport] = []
        for row in rows:
            item = _decode(RestoreRehearsalReport, row["payload"])
            if item is not None:
                out.append(item)
        return out

    def record_plan(self, plan: FailoverPlan) -> FailoverPlan:
        return self.record_plan_with_outbox(plan, ())

    def get_plan(self, plan_id: str) -> FailoverPlan | None:
        self.ensure_schema()
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT payload FROM jarvis_dr_failover_plans WHERE plan_id=?",
                (plan_id,),
            ).fetchone()
        if not row:
            return None
        return _decode(FailoverPlan, row["payload"])

    def record_projection(self, projection: HaHealthProjection) -> HaHealthProjection:
        return self.record_projection_with_outbox(projection, ())

    def latest_projection(self) -> HaHealthProjection | None:
        self.ensure_schema()
        with closing(self._connect()) as db:
            row = db.execute(
                """
                SELECT payload FROM jarvis_dr_ha_projections
                ORDER BY observed_at DESC LIMIT 1
                """
            ).fetchone()
        if not row:
            return None
        return _decode(HaHealthProjection, row["payload"])

    def record_binding(self, binding: DrRunbookBinding) -> DrRunbookBinding:
        return self.record_binding_with_outbox(binding, ())

    def get_binding(self, runbook_id: str) -> DrRunbookBinding | None:
        self.ensure_schema()
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT payload FROM jarvis_dr_runbook_bindings WHERE runbook_id=?",
                (runbook_id,),
            ).fetchone()
        if not row:
            return None
        return _decode(DrRunbookBinding, row["payload"])

    def record_posture(self, posture: SiteAgentPosture) -> SiteAgentPosture:
        return self.record_posture_with_outbox(posture, ())

    def get_posture(self, agent_id: str) -> SiteAgentPosture | None:
        self.ensure_schema()
        with closing(self._connect()) as db:
            row = db.execute(
                "SELECT payload FROM jarvis_dr_site_agent_posture WHERE agent_id=?",
                (agent_id,),
            ).fetchone()
        if not row:
            return None
        return _decode(SiteAgentPosture, row["payload"])
