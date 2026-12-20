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
import uuid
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
    status TEXT NOT NULL CHECK(status IN ('pending','processing','published','failed')),
    schema_version TEXT NOT NULL,
    claimed_by TEXT,
    lease_expires_at REAL,
    fencing_token INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_jarvis_dr_outbox_drain
    ON jarvis_dr_outbox(status, outbox_id);
"""

_DEFAULT_LEASE_SECONDS = 30.0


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

    def __init__(
        self,
        database: str | Path,
        *,
        worker_id: str | None = None,
        lease_seconds: float = _DEFAULT_LEASE_SECONDS,
    ):
        self.database = str(database)
        self.worker_id = str(worker_id or f"dr-worker-{uuid.uuid4().hex}")
        self.lease_seconds = float(lease_seconds) if lease_seconds > 0 else _DEFAULT_LEASE_SECONDS

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.database, timeout=30)
        conn.row_factory = sqlite3.Row
        return conn

    def ensure_schema(self) -> None:
        with closing(self._connect()) as db:
            db.executescript(_SCHEMA_SQL)
            # Migrate tips created before claim/lease / processing status.
            # SQLite cannot ALTER CHECK constraints — rebuild when needed.
            master = db.execute(
                "SELECT sql FROM sqlite_master WHERE type='table' AND name='jarvis_dr_outbox'"
            ).fetchone()
            table_sql = str(master[0] or "") if master else ""
            cols = {
                row[1] for row in db.execute("PRAGMA table_info(jarvis_dr_outbox)").fetchall()
            }
            needs_rebuild = bool(table_sql) and (
                "'processing'" not in table_sql
                or "claimed_by" not in cols
                or "lease_expires_at" not in cols
                or "fencing_token" not in cols
            )
            if needs_rebuild:
                claimed_expr = "claimed_by" if "claimed_by" in cols else "NULL"
                lease_expr = "lease_expires_at" if "lease_expires_at" in cols else "NULL"
                fence_expr = "fencing_token" if "fencing_token" in cols else "0"
                db.execute("BEGIN IMMEDIATE")
                try:
                    db.execute("DROP TABLE IF EXISTS jarvis_dr_outbox_v2")
                    db.execute(
                        """
                        CREATE TABLE jarvis_dr_outbox_v2 (
                            outbox_id INTEGER PRIMARY KEY AUTOINCREMENT,
                            event_id TEXT NOT NULL UNIQUE,
                            event_type TEXT NOT NULL,
                            subject TEXT NOT NULL,
                            body TEXT NOT NULL,
                            created_at REAL NOT NULL,
                            status TEXT NOT NULL
                                CHECK(status IN ('pending','processing','published','failed')),
                            schema_version TEXT NOT NULL,
                            claimed_by TEXT,
                            lease_expires_at REAL,
                            fencing_token INTEGER NOT NULL DEFAULT 0
                        )
                        """
                    )
                    db.execute(
                        f"""
                        INSERT INTO jarvis_dr_outbox_v2 (
                            outbox_id, event_id, event_type, subject, body, created_at,
                            status, schema_version, claimed_by, lease_expires_at, fencing_token
                        )
                        SELECT
                            outbox_id, event_id, event_type, subject, body, created_at,
                            CASE
                                WHEN status IN ('pending','processing','published','failed')
                                    THEN status
                                ELSE 'pending'
                            END,
                            schema_version,
                            {claimed_expr}, {lease_expr}, {fence_expr}
                        FROM jarvis_dr_outbox
                        """
                    )
                    db.execute("DROP TABLE jarvis_dr_outbox")
                    db.execute("ALTER TABLE jarvis_dr_outbox_v2 RENAME TO jarvis_dr_outbox")
                    db.execute(
                        "CREATE INDEX IF NOT EXISTS idx_jarvis_dr_outbox_drain "
                        "ON jarvis_dr_outbox(status, outbox_id)"
                    )
                    db.execute("COMMIT")
                except Exception:
                    db.execute("ROLLBACK")
                    raise
            else:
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
        """Read-only view of claimable pending rows (does not claim)."""
        limit = max(1, min(int(limit), 500))
        self.ensure_schema()
        self.recover_expired_leases()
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

    def recover_expired_leases(self, *, now: float | None = None) -> int:
        """Requeue processing rows whose lease expired (crash mid-drain)."""
        stamp = time.time() if now is None else float(now)
        self.ensure_schema()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                cur = db.execute(
                    """
                    UPDATE jarvis_dr_outbox
                    SET status='pending', claimed_by=NULL, lease_expires_at=NULL
                    WHERE status='processing'
                      AND (lease_expires_at IS NULL OR lease_expires_at < ?)
                    """,
                    (stamp,),
                )
                db.execute("COMMIT")
                return int(cur.rowcount or 0)
            except Exception:
                db.execute("ROLLBACK")
                raise

    def _claim_pending_batch(
        self, *, max_batch: int, now: float | None = None
    ) -> list[tuple[int, str, int, str]]:
        """Claim pending rows → processing with lease + fencing token.

        Returns list of (outbox_id, event_id, fencing_token, body).
        """
        limit = max(1, min(int(max_batch), 500))
        stamp = time.time() if now is None else float(now)
        lease_until = stamp + self.lease_seconds
        self.ensure_schema()
        claimed: list[tuple[int, str, int, str]] = []
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                # Recover expired leases inside the same write lock as the claim
                # so a second drain cannot list the same pending rows.
                db.execute(
                    """
                    UPDATE jarvis_dr_outbox
                    SET status='pending', claimed_by=NULL, lease_expires_at=NULL
                    WHERE status='processing'
                      AND (lease_expires_at IS NULL OR lease_expires_at < ?)
                    """,
                    (stamp,),
                )
                rows = db.execute(
                    """
                    SELECT outbox_id, event_id, body, fencing_token
                    FROM jarvis_dr_outbox
                    WHERE status='pending'
                    ORDER BY outbox_id ASC
                    LIMIT ?
                    """,
                    (limit,),
                ).fetchall()
                for row in rows:
                    outbox_id = int(row["outbox_id"])
                    next_token = int(row["fencing_token"] or 0) + 1
                    db.execute(
                        """
                        UPDATE jarvis_dr_outbox
                        SET status='processing',
                            claimed_by=?,
                            lease_expires_at=?,
                            fencing_token=?
                        WHERE outbox_id=? AND status='pending'
                        """,
                        (self.worker_id, lease_until, next_token, outbox_id),
                    )
                    if db.execute("SELECT changes()").fetchone()[0]:
                        claimed.append(
                            (
                                outbox_id,
                                str(row["event_id"]),
                                next_token,
                                str(row["body"]),
                            )
                        )
                db.execute("COMMIT")
            except Exception:
                db.execute("ROLLBACK")
                raise
        return claimed

    def _complete_claimed(
        self,
        *,
        outbox_id: int,
        fencing_token: int,
        status: str,
    ) -> bool:
        """Fenced complete: only the claiming worker/token may finalize."""
        if status not in ("published", "failed", "pending"):
            raise ValueError("outbox_complete_status_invalid")
        self.ensure_schema()
        with closing(self._connect()) as db:
            db.execute("BEGIN IMMEDIATE")
            try:
                if status == "pending":
                    cur = db.execute(
                        """
                        UPDATE jarvis_dr_outbox
                        SET status='pending', claimed_by=NULL, lease_expires_at=NULL
                        WHERE outbox_id=? AND status='processing'
                          AND claimed_by=? AND fencing_token=?
                        """,
                        (outbox_id, self.worker_id, int(fencing_token)),
                    )
                else:
                    cur = db.execute(
                        """
                        UPDATE jarvis_dr_outbox
                        SET status=?, claimed_by=NULL, lease_expires_at=NULL
                        WHERE outbox_id=? AND status='processing'
                          AND claimed_by=? AND fencing_token=?
                        """,
                        (status, outbox_id, self.worker_id, int(fencing_token)),
                    )
                db.execute("COMMIT")
                return int(cur.rowcount or 0) == 1
            except Exception:
                db.execute("ROLLBACK")
                raise

    def mark_outbox_published(self, event_ids: Sequence[str]) -> int:
        """Legacy helper — prefer fenced ``_complete_claimed`` during drain."""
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
                    SET status='published', claimed_by=NULL, lease_expires_at=NULL
                    WHERE event_id=? AND status IN ('pending','processing')
                    """,
                    (str(event_id),),
                )
                updated += int(cur.rowcount or 0)
            db.execute("COMMIT")
        return updated

    def publish_pending_to_bus(
        self,
        bus: Any,
        *,
        max_batch: int = 100,
        _fail_after_publish_before_mark: bool = False,
    ) -> Mapping[str, Any]:
        """Claim → publish → fenced mark per row (no concurrent double-publish).

        Mid-batch bus failures mark that row ``failed`` (or leave others
        unclaimed). Successfully published rows are marked ``published``
        immediately so a crash cannot leave them sticky ``pending``.

        ``bus`` must be an injected ``EventBusPort`` (or test double). This
        island does **not** fabricate EventBus composition / wiring.
        """
        if bus is None:
            raise ValueError("event_bus_required_unwired_island")
        claimed = self._claim_pending_batch(max_batch=max_batch)
        published = 0
        failed = 0
        marked = 0
        decode_failed = 0
        for outbox_id, event_id, fence, body in claimed:
            event = _decode_event(body)
            if event is None:
                if self._complete_claimed(
                    outbox_id=outbox_id, fencing_token=fence, status="failed"
                ):
                    decode_failed += 1
                    failed += 1
                    marked += 1
                continue
            try:
                result = bus.publish(event)
            except Exception:
                if self._complete_claimed(
                    outbox_id=outbox_id, fencing_token=fence, status="failed"
                ):
                    failed += 1
                    marked += 1
                continue
            if _fail_after_publish_before_mark:
                # Test hook: simulate crash after bus accepted, before mark.
                raise RuntimeError("injected_crash_after_publish_before_mark")
            if isinstance(result, Mapping) and result.get("ok") is True:
                if self._complete_claimed(
                    outbox_id=outbox_id, fencing_token=fence, status="published"
                ):
                    published += 1
                    marked += 1
                else:
                    # Lost fence — another worker completed; do not re-publish.
                    failed += 1
            else:
                if self._complete_claimed(
                    outbox_id=outbox_id, fencing_token=fence, status="failed"
                ):
                    failed += 1
                    marked += 1
        return {
            "ok": failed == 0 and decode_failed == 0,
            "attempted": len(claimed),
            "published": published,
            "failed": failed,
            "decode_failed": decode_failed,
            "marked": marked,
            "worker_id": self.worker_id,
            "fenced": True,
            "second_bus": False,
            "event_bus_composition": "UNWIRED",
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
