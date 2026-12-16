"""SQLite persistence for JARVIS 3.0 Phase 7 DR/HA (advisory-only).

Physical failover / production restore never authorized. Corrupt or
authority-tainted rows fail closed to None/empty.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from dataclasses import asdict
from pathlib import Path
from typing import Any, Sequence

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
"""


def _encode(record: Any) -> str:
    return json.dumps(asdict(record), separators=(",", ":"), sort_keys=True)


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


class SqliteDisasterRecoveryStore:
    """Durable Phase 7 DR/HA store. Advisory-only; no physical writes."""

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

    def record_backup(self, artifact: BackupArtifact) -> BackupArtifact:
        if artifact.authority != "none" or artifact.authorizes_physical_execution:
            raise ValueError("dr_physical_execution_forbidden")
        if artifact.claims_dr_ready:
            raise ValueError("backup_cannot_claim_dr_ready")
        self.ensure_schema()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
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
            db.commit()
        return artifact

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
        if report.production_authorized or report.authorizes_physical_execution:
            raise ValueError("rehearsal_production_authorization_forbidden")
        self.ensure_schema()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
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
            db.commit()
        return report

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
        if plan.failover_enabled or plan.authorizes_physical_execution:
            raise ValueError("physical_failover_must_stay_disabled")
        self.ensure_schema()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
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
            db.commit()
        return plan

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
        if projection.ha_complete or projection.authorizes_physical_execution:
            raise ValueError("ha_complete_forbidden_without_acceptance")
        self.ensure_schema()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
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
            db.commit()
        return projection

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
        if binding.authorizes_physical_execution:
            raise ValueError("dr_physical_execution_forbidden")
        self.ensure_schema()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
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
            db.commit()
        return binding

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
        if posture.write_authority or posture.command_receiver_enabled:
            raise ValueError("site_agent_write_authority_forbidden")
        self.ensure_schema()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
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
            db.commit()
        return posture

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
