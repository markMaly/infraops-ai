"""Durable incremental dashboard projections. Reads never publish business events."""
import json
import time

from resolver.application.ports.workspace_store import workspace_port_ensure_schema as workspace_ensure_schema, workspace_port_sqlite as workspace_sqlite

PROJECTION_NAMES = (
    "active_incidents",
    "severity_counts",
    "infrastructure_health",
    "recurring_problems",
    "recent_resolutions",
    "top_recommendations",
    "dependency_impact",
    "dashboard_summary",
)


def workspace_projection_ensure(database):
    workspace_ensure_schema(database)
    with workspace_sqlite(database) as db, db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS workspace_projections (
                name TEXT NOT NULL,
                environment TEXT NOT NULL,
                payload TEXT NOT NULL,
                revision INTEGER NOT NULL,
                checkpoint INTEGER NOT NULL,
                updated REAL NOT NULL,
                PRIMARY KEY (name, environment)
            )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS workspace_projection_checkpoints (
                consumer TEXT PRIMARY KEY,
                last_sequence INTEGER NOT NULL,
                updated REAL NOT NULL
            )"""
        )


def workspace_projection_get(database, name, environment="default"):
    workspace_projection_ensure(database)
    with workspace_sqlite(database) as db:
        row = db.execute(
            "SELECT payload, revision, checkpoint, updated FROM workspace_projections WHERE name=? AND environment=?",
            (name, environment or "default"),
        ).fetchone()
    if not row:
        return None
    try:
        payload = json.loads(row["payload"])
    except Exception:
        return None
    return {
        "name": name,
        "environment": environment,
        "payload": payload,
        "revision": row["revision"],
        "checkpoint": row["checkpoint"],
        "updated": row["updated"],
    }


def workspace_projection_put(database, name, payload, *, environment="default", revision=1, checkpoint=0, now=None):
    workspace_projection_ensure(database)
    stamp = time.time() if now is None else now
    with workspace_sqlite(database) as db, db:
        db.execute(
            "INSERT INTO workspace_projections(name,environment,payload,revision,checkpoint,updated) VALUES (?,?,?,?,?,?) "
            "ON CONFLICT(name,environment) DO UPDATE SET payload=excluded.payload,revision=excluded.revision,"
            "checkpoint=excluded.checkpoint,updated=excluded.updated",
            (name, environment or "default", json.dumps(payload, default=str, sort_keys=True), int(revision), int(checkpoint), stamp),
        )
    return {"name": name, "revision": revision, "checkpoint": checkpoint}


def workspace_projection_rebuild(database, *, environment="default", incidents=None, health=None, problems=None, now=None):
    stamp = time.time() if now is None else now
    incidents = list(incidents or [])
    open_rows = [row for row in incidents if row.get("open")]
    severity = {}
    for row in open_rows:
        key = str(row.get("severity") or "warning")
        severity[key] = severity.get(key, 0) + 1
    summary = {
        "active_incidents": len(open_rows),
        "severity_counts": severity,
        "health": health or {},
        "problems": problems or [],
        "observed_at": stamp,
        "business_writes": False,
    }
    current = workspace_projection_get(database, "dashboard_summary", environment)
    revision = int((current or {}).get("revision") or 0) + 1
    workspace_projection_put(database, "dashboard_summary", summary, environment=environment, revision=revision, now=stamp)
    workspace_projection_put(database, "active_incidents", {"incidents": open_rows}, environment=environment, revision=revision, now=stamp)
    workspace_projection_put(database, "severity_counts", severity, environment=environment, revision=revision, now=stamp)
    workspace_projection_put(database, "infrastructure_health", health or {}, environment=environment, revision=revision, now=stamp)
    workspace_projection_put(database, "recurring_problems", {"problems": problems or []}, environment=environment, revision=revision, now=stamp)
    return summary


def workspace_projection_apply_event(database, event, *, now=None):
    stamp = time.time() if now is None else now
    workspace_projection_ensure(database)
    sequence = int((event or {}).get("sequence") or 0)
    with workspace_sqlite(database) as db, db:
        db.execute(
            "INSERT INTO workspace_projection_checkpoints(consumer,last_sequence,updated) VALUES (?,?,?) "
            "ON CONFLICT(consumer) DO UPDATE SET last_sequence=excluded.last_sequence,updated=excluded.updated",
            ("workspace.dashboard", sequence, stamp),
        )
    return {"applied": True, "sequence": sequence, "authority": "none"}
