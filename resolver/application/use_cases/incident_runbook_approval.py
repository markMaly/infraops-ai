"""Propose reusable runbooks from repeated verified manual recoveries. Approval does not grant execution."""
import time
import uuid

from resolver.application.ports.workspace_store import (
    workspace_port_ensure_schema as workspace_ensure_schema,
    workspace_port_sqlite as workspace_sqlite,
)
from resolver.application.use_cases.workspace_events import workspace_publish_event
from resolver.domain.workspace.untrusted_input import workspace_sanitize_external_text, workspace_text_contains_command


def incident_runbook_propose(database, *, user_id, environment, fingerprint=None, now=None):
    workspace_ensure_schema(database)
    stamp = time.time() if now is None else now
    notes = []
    with workspace_sqlite(database) as db:
        for row in db.execute(
            "SELECT verdict, note FROM incident_operator_feedback WHERE user_id=? AND environment=? AND verdict IN ('successful_manual_recovery','permanent_resolution') ORDER BY created DESC LIMIT 20",
            (user_id, environment or "default"),
        ):
            notes.append(row["note"] or row["verdict"])
    samples = len(notes)
    if samples < 2:
        return {
            "proposed": False,
            "reason": "insufficient_repeated_manual_recoveries",
            "samples": samples,
            "executable": False,
            "approval_required": True,
            "authority": "none",
        }
    procedure = workspace_sanitize_external_text(" | ".join(str(item) for item in notes[:5]), 500)
    if procedure.get("contains_command_like_text") or workspace_text_contains_command(procedure.get("text") or ""):
        return {
            "proposed": False,
            "reason": "untrusted_procedure_text",
            "samples": samples,
            "executable": False,
            "approval_required": True,
            "authority": "none",
        }
    ident = uuid.uuid4().hex
    with workspace_sqlite(database) as db, db:
        db.execute(
            "INSERT INTO incident_runbook_proposals(id,user_id,environment,fingerprint,procedure,samples,state,approved_by,executable,created,updated) VALUES (?,?,?,?,?,?,?,?,0,?,?)",
            (ident, user_id, environment or "default", fingerprint, procedure.get("text") or "manual recovery", samples, "proposed", None, stamp, stamp),
        )
    try:
        workspace_publish_event(
            database, "runbook.proposed", ident,
            {"samples": samples, "environment": environment, "authority": "none"},
            now=stamp,
        )
    except Exception:
        pass
    return {
        "proposed": True,
        "runbook_id": ident,
        "state": "proposed",
        "samples": samples,
        "procedure": procedure.get("text"),
        "executable": False,
        "approval_required": True,
        "permissions_expanded": False,
        "authority": "none",
    }


def incident_runbook_approve(database, *, user_id, environment, runbook_id, approved=False, now=None):
    workspace_ensure_schema(database)
    stamp = time.time() if now is None else now
    if not approved:
        return {
            "ok": False,
            "reason": "approval_required",
            "executable": False,
            "authority": "none",
        }
    with workspace_sqlite(database) as db, db:
        row = db.execute(
            "SELECT id, state FROM incident_runbook_proposals WHERE id=? AND user_id=? AND environment=?",
            (runbook_id, user_id, environment or "default"),
        ).fetchone()
        if row is None:
            return {"ok": False, "reason": "runbook_not_found", "executable": False, "authority": "none"}
        db.execute(
            "UPDATE incident_runbook_proposals SET state=?, approved_by=?, executable=0, updated=? WHERE id=?",
            ("approved", user_id, stamp, runbook_id),
        )
    try:
        workspace_publish_event(
            database, "runbook.approved", runbook_id,
            {"environment": environment, "executable": False, "authority": "none"},
            now=stamp,
        )
    except Exception:
        pass
    return {
        "ok": True,
        "runbook_id": runbook_id,
        "state": "approved",
        "executable": False,
        "execution_authorized": False,
        "typed_action_required": True,
        "permissions_expanded": False,
        "authority": "none",
    }
