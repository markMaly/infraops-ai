"""Authorized Jira postmortem publication with idempotency. Writes stay behind existing Jira gates."""
import json
import os
import time

from resolver.application.ports.workspace_store import (
    workspace_port_ensure_schema as workspace_ensure_schema,
    workspace_port_sqlite as workspace_sqlite,
)
from resolver.application.use_cases.jira_updates import jira_update_preview, jira_update_record_comment
from resolver.application.use_cases.workspace_events import workspace_publish_event


def incident_postmortem_publish(database, *, user_id, environment, investigation_id, issue_key, role="admin", now=None):
    workspace_ensure_schema(database)
    stamp = time.time() if now is None else now
    if role not in ("admin", "operator", "machine"):
        return {
            "ok": False,
            "reason": "unauthorized",
            "jira_published": False,
            "submitted": False,
            "authority": "none",
        }
    if not issue_key:
        raise ValueError("issue_key_required")
    with workspace_sqlite(database) as db:
        row = db.execute(
            "SELECT payload FROM incident_postmortems WHERE investigation_id=? AND user_id=? AND environment=?",
            (investigation_id, user_id, environment or "default"),
        ).fetchone()
    if row is None:
        return {"ok": False, "reason": "postmortem_not_found", "jira_published": False, "authority": "none"}
    report = json.loads(row["payload"])
    preview = jira_update_preview(
        {"id": investigation_id, "summary": report.get("executive_summary")},
        {
            "affected": (report.get("impact") or {}).get("affected") or [],
            "probable_root_cause": report.get("root_cause"),
            "diagnostics": report.get("supporting_evidence") or [],
            "related": report.get("related_jira") or [],
            "verification_outcome": "unknown",
        },
    )
    digest = preview["digest"]
    with workspace_sqlite(database) as db:
        existing = db.execute(
            "SELECT digest, submitted FROM incident_postmortem_publications WHERE digest=?",
            (digest,),
        ).fetchone()
    if existing:
        return {
            "ok": True,
            "duplicate": True,
            "digest": digest,
            "jira_published": False,
            "submitted": False,
            "authority": "none",
        }
    recorded = jira_update_record_comment(database, issue_key, digest, now=stamp)
    write_enabled = os.environ.get("INFRAOPS_JIRA_WRITE_ENABLED") == "1" and os.environ.get("INFRAOPS_JIRA_ENABLED") == "1"
    submitted = False
    reason = "preview_only"
    if write_enabled:
        writer = globals().get("jira_add_comment") or globals().get("jira_comment")
        if callable(writer):
            try:
                writer(issue_key, json.dumps(preview["preview"], default=str))
                submitted = True
                reason = "submitted"
            except Exception:
                submitted = False
                reason = "jira_write_failed"
        else:
            reason = "jira_writer_unavailable"
    with workspace_sqlite(database) as db, db:
        db.execute(
            "INSERT INTO incident_postmortem_publications(digest,investigation_id,user_id,environment,issue_key,submitted,created) VALUES (?,?,?,?,?,?,?)",
            (digest, investigation_id, user_id, environment or "default", issue_key, 1 if submitted else 0, stamp),
        )
    try:
        workspace_publish_event(
            database, "postmortem.published", investigation_id,
            {"issue_key": issue_key, "digest": digest, "submitted": submitted, "authority": "none"},
            now=stamp, occurrence=digest,
        )
        workspace_publish_event(
            database, "knowledge.updated", issue_key,
            {"kind": "postmortem", "environment": environment, "authority": "none"},
            now=stamp, occurrence="postmortem:" + digest,
        )
    except Exception:
        pass
    return {
        "ok": True,
        "duplicate": False,
        "digest": digest,
        "preview": preview["preview"],
        "recorded": recorded,
        "write_enabled": write_enabled,
        "submitted": submitted,
        "jira_published": submitted,
        "reason": reason,
        "facts_distinguished_from_hypotheses": report.get("facts_distinguished_from_hypotheses") is True,
        "authority": "none",
        "production_go": False,
    }
