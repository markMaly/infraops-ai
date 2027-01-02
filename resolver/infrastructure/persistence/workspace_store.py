"""Durable workspace, Jira knowledge, recovery experience, and event projection tables."""
import json
import sqlite3
import time
from contextlib import closing, contextmanager


@contextmanager
def workspace_sqlite(database):
    with closing(sqlite3.connect(database, timeout=30)) as db, db:
        db.execute("PRAGMA busy_timeout=30000")
        db.row_factory = sqlite3.Row
        yield db


_SCHEMA_READY = set()
_SCHEMA_VERSION = 4


def workspace_ensure_schema(database):
    key = str(database) + ":" + str(_SCHEMA_VERSION)
    if key in _SCHEMA_READY:
        return
    with workspace_sqlite(database) as db, db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS workspace_preferences (
                user_id TEXT NOT NULL,
                environment TEXT NOT NULL,
                payload TEXT NOT NULL,
                revision INTEGER NOT NULL,
                updated REAL NOT NULL,
                PRIMARY KEY (user_id, environment)
            );
            CREATE TABLE IF NOT EXISTS workspace_learning (
                user_id TEXT NOT NULL,
                environment TEXT NOT NULL,
                kind TEXT NOT NULL,
                subject TEXT NOT NULL,
                count INTEGER NOT NULL,
                last_seen REAL NOT NULL,
                PRIMARY KEY (user_id, environment, kind, subject)
            );
            CREATE TABLE IF NOT EXISTS workspace_events (
                event_id TEXT PRIMARY KEY,
                idempotency_key TEXT NOT NULL UNIQUE,
                type TEXT NOT NULL,
                source TEXT NOT NULL,
                subject TEXT NOT NULL,
                correlation_id TEXT,
                causation_id TEXT,
                sequence INTEGER NOT NULL,
                observed_at REAL NOT NULL,
                payload TEXT NOT NULL,
                processed INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS workspace_event_failures (
                event_id TEXT PRIMARY KEY,
                attempts INTEGER NOT NULL,
                last_error TEXT,
                dead_letter INTEGER NOT NULL DEFAULT 0,
                updated REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS workspace_event_cursors (
                consumer TEXT PRIMARY KEY,
                last_sequence INTEGER NOT NULL,
                updated REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS jira_history_issues (
                issue_key TEXT PRIMARY KEY,
                project TEXT NOT NULL,
                summary TEXT,
                status TEXT,
                resolution TEXT,
                issue_type TEXT,
                priority TEXT,
                components TEXT,
                labels TEXT,
                created REAL,
                resolved REAL,
                updated REAL,
                fingerprint TEXT,
                service TEXT,
                environment TEXT,
                site TEXT,
                root_cause TEXT,
                error_signature TEXT,
                recovery_action TEXT,
                outcome_state TEXT,
                description TEXT,
                comments TEXT,
                accessible INTEGER NOT NULL DEFAULT 1,
                permission_scope TEXT,
                indexed_at REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS jira_history_checkpoint (
                project TEXT PRIMARY KEY,
                updated_after TEXT,
                next_page_token TEXT,
                last_success REAL,
                last_error TEXT,
                last_status TEXT,
                pages INTEGER NOT NULL DEFAULT 0
            );
            CREATE TABLE IF NOT EXISTS recovery_experience (
                id TEXT PRIMARY KEY,
                fingerprint TEXT,
                incident TEXT,
                generation INTEGER,
                context TEXT,
                root_cause_evidence TEXT,
                selected_action TEXT,
                alternatives TEXT,
                decision_reasons TEXT,
                execution_result TEXT,
                verification_result TEXT,
                stability TEXT,
                recovery_seconds REAL,
                user_feedback TEXT,
                jira_refs TEXT,
                recurrence INTEGER NOT NULL DEFAULT 0,
                created REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS recurring_problems (
                id TEXT PRIMARY KEY,
                fingerprint TEXT,
                service TEXT,
                window_seconds INTEGER NOT NULL,
                occurrences INTEGER NOT NULL,
                recommendation TEXT,
                jira_problem_key TEXT,
                created REAL NOT NULL,
                updated REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS resolution_requests (
                incident TEXT PRIMARY KEY,
                request_id TEXT NOT NULL,
                state TEXT NOT NULL,
                plan_digest TEXT,
                config_digest TEXT,
                updated REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS workspace_jira_comments (
                issue_key TEXT NOT NULL,
                digest TEXT NOT NULL,
                created REAL NOT NULL,
                PRIMARY KEY (issue_key, digest)
            );
            CREATE TABLE IF NOT EXISTS jira_history_sync_leases (
                project TEXT PRIMARY KEY,
                owner TEXT NOT NULL,
                expires REAL NOT NULL
            );
            CREATE INDEX IF NOT EXISTS idx_workspace_events_seq ON workspace_events(sequence);
            CREATE INDEX IF NOT EXISTS idx_workspace_events_pending ON workspace_events(processed, sequence);
            CREATE INDEX IF NOT EXISTS idx_jira_history_service ON jira_history_issues(service, environment);
            CREATE INDEX IF NOT EXISTS idx_jira_history_project_updated ON jira_history_issues(project, updated);
            CREATE INDEX IF NOT EXISTS idx_jira_history_accessible ON jira_history_issues(accessible, issue_key);
            CREATE INDEX IF NOT EXISTS idx_recovery_experience_fp ON recovery_experience(fingerprint);
            CREATE TABLE IF NOT EXISTS workspace_projections (
                name TEXT NOT NULL,
                environment TEXT NOT NULL,
                payload TEXT NOT NULL,
                revision INTEGER NOT NULL,
                checkpoint INTEGER NOT NULL,
                updated REAL NOT NULL,
                PRIMARY KEY (name, environment)
            );
            CREATE TABLE IF NOT EXISTS incident_investigations (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                environment TEXT NOT NULL,
                incident TEXT,
                lifecycle TEXT NOT NULL,
                payload TEXT NOT NULL,
                created REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS incident_operator_feedback (
                id TEXT PRIMARY KEY,
                investigation_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                environment TEXT NOT NULL,
                verdict TEXT NOT NULL,
                note TEXT,
                created REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS incident_postmortems (
                investigation_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                environment TEXT NOT NULL,
                payload TEXT NOT NULL,
                created REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS incident_recovery_locks (
                lock_key TEXT PRIMARY KEY,
                owner TEXT NOT NULL,
                expires REAL NOT NULL,
                updated REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS incident_cluster_overrides (
                id TEXT PRIMARY KEY,
                environment TEXT NOT NULL,
                kind TEXT NOT NULL,
                cluster_id TEXT,
                member_ids TEXT NOT NULL,
                state TEXT NOT NULL,
                user_id TEXT NOT NULL,
                created REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS incident_runbook_proposals (
                id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL,
                environment TEXT NOT NULL,
                fingerprint TEXT,
                procedure TEXT NOT NULL,
                samples INTEGER NOT NULL,
                state TEXT NOT NULL,
                approved_by TEXT,
                executable INTEGER NOT NULL DEFAULT 0,
                created REAL NOT NULL,
                updated REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS incident_postmortem_publications (
                digest TEXT PRIMARY KEY,
                investigation_id TEXT NOT NULL,
                user_id TEXT NOT NULL,
                environment TEXT NOT NULL,
                issue_key TEXT NOT NULL,
                submitted INTEGER NOT NULL,
                created REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS workspace_projection_checkpoints (
                consumer TEXT PRIMARY KEY,
                last_sequence INTEGER NOT NULL,
                updated REAL NOT NULL
            );
            CREATE TABLE IF NOT EXISTS cache_revision_log (
                scope TEXT PRIMARY KEY,
                revision INTEGER NOT NULL,
                updated REAL NOT NULL
            );
            """
        )
        db.execute("BEGIN IMMEDIATE")
        columns = {row[1] for row in db.execute("PRAGMA table_info(jira_history_checkpoint)")}
        if "pending_updated_after" not in columns:
            db.execute("ALTER TABLE jira_history_checkpoint ADD COLUMN pending_updated_after TEXT")
            db.execute("UPDATE jira_history_checkpoint SET updated_after=NULL, next_page_token=NULL, last_success=NULL, last_status='legacy_pagination_restart' WHERE next_page_token IS NOT NULL")
    _SCHEMA_READY.add(key)


def workspace_next_sequence(db):
    row = db.execute("SELECT COALESCE(MAX(sequence), 0) FROM workspace_events").fetchone()
    return int(row[0]) + 1


def workspace_append_event(database, event, now=None):
    workspace_ensure_schema(database)
    stamp = time.time() if now is None else now
    event_id = event["event_id"]
    key = event["idempotency_key"]
    with workspace_sqlite(database) as db, db:
        db.execute("BEGIN IMMEDIATE")
        existing = db.execute(
            "SELECT event_id, sequence FROM workspace_events WHERE idempotency_key=? OR event_id=?",
            (key, event_id),
        ).fetchone()
        if existing:
            return {"duplicate": True, "event_id": existing["event_id"], "sequence": existing["sequence"]}
        sequence = workspace_next_sequence(db)
        db.execute(
            "INSERT INTO workspace_events(event_id,idempotency_key,type,source,subject,correlation_id,causation_id,sequence,observed_at,payload,processed) VALUES (?,?,?,?,?,?,?,?,?,?,0)",
            (
                event_id,
                key,
                event["type"],
                event.get("source") or "workspace",
                event.get("subject") or "",
                event.get("correlation_id"),
                event.get("causation_id"),
                sequence,
                event.get("observed_at") if event.get("observed_at") is not None else stamp,
                json.dumps(event.get("payload") or {}, sort_keys=True),
            ),
        )
        return {"duplicate": False, "event_id": event_id, "sequence": sequence}


def workspace_mark_event_processed(database, event_id, *, ok, error=None, now=None):
    stamp = time.time() if now is None else now
    with workspace_sqlite(database) as db, db:
        db.execute("BEGIN IMMEDIATE")
        if ok:
            db.execute("UPDATE workspace_events SET processed=1 WHERE event_id=?", (event_id,))
            return
        row = db.execute("SELECT attempts FROM workspace_event_failures WHERE event_id=?", (event_id,)).fetchone()
        attempts = int(row["attempts"]) + 1 if row else 1
        dead = 1 if attempts >= 5 else 0
        db.execute(
            "INSERT INTO workspace_event_failures(event_id,attempts,last_error,dead_letter,updated) VALUES (?,?,?,?,?) "
            "ON CONFLICT(event_id) DO UPDATE SET attempts=excluded.attempts,last_error=excluded.last_error,dead_letter=excluded.dead_letter,updated=excluded.updated",
            (event_id, attempts, str(error or "processing_failed")[:300], dead, stamp),
        )


def workspace_replay_events(database, after_sequence=0, limit=100):
    workspace_ensure_schema(database)
    limit = 100 if type(limit) is not int else max(1, min(limit, 200))
    after = 0 if type(after_sequence) is not int else max(0, after_sequence)
    with workspace_sqlite(database) as db:
        rows = db.execute(
            "SELECT event_id,type,source,subject,correlation_id,causation_id,sequence,observed_at,payload,processed "
            "FROM workspace_events WHERE sequence>? ORDER BY sequence ASC LIMIT ?",
            (after, limit),
        ).fetchall()
    events = []
    for row in rows:
        events.append({
            "event_id": row["event_id"],
            "type": row["type"],
            "source": row["source"],
            "subject": row["subject"],
            "correlation_id": row["correlation_id"],
            "causation_id": row["causation_id"],
            "sequence": row["sequence"],
            "observed_at": row["observed_at"],
            "payload": json.loads(row["payload"]),
            "processed": bool(row["processed"]),
        })
    return events


from resolver.infrastructure.cache import memory as _cache_memory_bind  # noqa: F401
from resolver.infrastructure.cache import redis_cache as _cache_redis_bind  # noqa: F401
try:
    _cache_redis_bind.cache_redis_start_listener()
except Exception:
    pass
from resolver.infrastructure.monitoring import cache_metrics as _cache_metrics_bind  # noqa: F401
from resolver.application.ports.workspace_store import bind_workspace_store
from resolver.infrastructure.persistence.workspace_event_bus import (
    attach_workspace_event_bus,
    bind_workspace_event_handler,
    register_workspace_event_consumer,
    start_workspace_event_consumption,
)

bind_workspace_store(
    workspace_ensure_schema=workspace_ensure_schema,
    workspace_sqlite=workspace_sqlite,
    workspace_append_event=workspace_append_event,
    workspace_mark_event_processed=workspace_mark_event_processed,
    workspace_replay_events=workspace_replay_events,
    attach_workspace_event_bus=attach_workspace_event_bus,
    start_workspace_event_consumption=start_workspace_event_consumption,
    register_workspace_event_consumer=register_workspace_event_consumer,
    bind_workspace_event_handler=bind_workspace_event_handler,
)
