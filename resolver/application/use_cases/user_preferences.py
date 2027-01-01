"""Server-side per-user workspace preferences."""
import json
import time

from resolver.application.use_cases.workspace_events import workspace_publish_event
from resolver.domain.workspace.preferences import (
    workspace_migrate_local_preferences,
    workspace_preference_defaults,
    workspace_preference_validate,
)
from resolver.application.ports.workspace_store import workspace_port_ensure_schema as workspace_ensure_schema, workspace_port_sqlite as workspace_sqlite


def user_preferences_get(database, user_id, environment="default"):
    workspace_ensure_schema(database)
    env = environment or "default"
    with workspace_sqlite(database) as db:
        row = db.execute(
            "SELECT payload, revision, updated FROM workspace_preferences WHERE user_id=? AND environment=?",
            (user_id, env),
        ).fetchone()
    if not row:
        defaults = workspace_preference_validate(workspace_preference_defaults(), user_id=user_id, environment=env)
        return {"preferences": defaults, "revision": 0, "persisted": False, "authority": "none"}
    payload = json.loads(row["payload"])
    payload["user_id"] = user_id
    payload["environment"] = env
    return {"preferences": payload, "revision": row["revision"], "updated": row["updated"], "persisted": True, "authority": "none"}


def user_preferences_put(database, user_id, payload, environment="default", *, expected_revision=None, now=None):
    workspace_ensure_schema(database)
    stamp = time.time() if now is None else now
    env = environment or "default"
    validated = workspace_preference_validate(payload, user_id=user_id, environment=env)
    with workspace_sqlite(database) as db, db:
        db.execute("BEGIN IMMEDIATE")
        row = db.execute(
            "SELECT revision FROM workspace_preferences WHERE user_id=? AND environment=?",
            (user_id, env),
        ).fetchone()
        current = int(row["revision"]) if row else 0
        if expected_revision is not None and int(expected_revision) != current:
            raise ValueError("preference_revision_conflict")
        revision = current + 1
        db.execute(
            "INSERT INTO workspace_preferences(user_id,environment,payload,revision,updated) VALUES (?,?,?,?,?) "
            "ON CONFLICT(user_id,environment) DO UPDATE SET payload=excluded.payload,revision=excluded.revision,updated=excluded.updated",
            (user_id, env, json.dumps(validated, sort_keys=True), revision, stamp),
        )
    workspace_publish_event(
        database,
        "preference.changed",
        user_id,
        {"environment": env, "revision": revision, "mode": validated["mode"]},
        now=stamp,
    )
    if payload.get("widgets") or payload.get("widget_order"):
        workspace_publish_event(
            database,
            "dashboard.configured",
            user_id,
            {"environment": env, "widgets": validated["widgets"]},
            now=stamp,
        )
    return {"preferences": validated, "revision": revision, "persisted": True, "authority": "none"}


def user_preferences_migrate(database, user_id, local_payload, environment="default"):
    current = user_preferences_get(database, user_id, environment)
    if current.get("persisted"):
        return {**current, "migrated": False, "reason": "server_preferences_already_present"}
    migrated = workspace_migrate_local_preferences(
        local_payload, user_id=user_id, environment=environment, existing=None
    )
    stored = user_preferences_put(database, user_id, migrated, environment)
    return {**stored, "migrated": True, "cross_user_leak": False}


def user_learning_record(database, user_id, environment, kind, subject, *, opted_in, now=None):
    if not opted_in:
        return {"recorded": False, "reason": "learning_disabled", "authority": "none"}
    if kind not in ("service", "action", "filter", "recommendation_accept", "recommendation_reject", "notification"):
        raise ValueError("invalid_learning_kind")
    stamp = time.time() if now is None else now
    workspace_ensure_schema(database)
    with workspace_sqlite(database) as db, db:
        db.execute(
            "INSERT INTO workspace_learning(user_id,environment,kind,subject,count,last_seen) VALUES (?,?,?,?,1,?) "
            "ON CONFLICT(user_id,environment,kind,subject) DO UPDATE SET count=count+1,last_seen=excluded.last_seen",
            (user_id, environment or "default", kind, str(subject)[:128], stamp),
        )
        db.execute(
            "DELETE FROM workspace_learning WHERE user_id=? AND last_seen<?",
            (user_id, stamp - 90 * 86400),
        )
    return {"recorded": True, "authority": "none", "execution_inferred": False}


def user_learning_inspect(database, user_id, environment="default"):
    workspace_ensure_schema(database)
    with workspace_sqlite(database) as db:
        rows = db.execute(
            "SELECT kind, subject, count, last_seen FROM workspace_learning WHERE user_id=? AND environment=? ORDER BY count DESC LIMIT 50",
            (user_id, environment or "default"),
        ).fetchall()
    suggestions = []
    for row in rows:
        if row["kind"] == "service" and row["count"] >= 3:
            suggestions.append({
                "kind": "pin_service",
                "subject": row["subject"],
                "reason": "Inspected " + str(row["count"]) + " times",
            })
        if row["kind"] == "action" and row["count"] >= 3:
            suggestions.append({
                "kind": "shortcut_action",
                "subject": row["subject"],
                "reason": "Used " + str(row["count"]) + " times",
            })
    return {
        "learned": [dict(row) for row in rows],
        "suggestions": suggestions,
        "authority": "none",
        "hides_critical_incidents": False,
        "infers_execution_permissions": False,
    }


def user_learning_reset(database, user_id, environment="default"):
    workspace_ensure_schema(database)
    with workspace_sqlite(database) as db, db:
        db.execute(
            "DELETE FROM workspace_learning WHERE user_id=? AND environment=?",
            (user_id, environment or "default"),
        )
    return {"reset": True, "authority": "none"}
