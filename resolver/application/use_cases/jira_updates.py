"""Structured Jira update previews from verified runtime data. Writes stay gated."""
import hashlib
import json
import os
import time

from resolver.domain.workspace.untrusted_input import workspace_sanitize_external_text
from resolver.application.ports.workspace_store import workspace_port_ensure_schema as workspace_ensure_schema, workspace_port_sqlite as workspace_sqlite


def jira_update_preview(incident, evidence):
    incident = incident if isinstance(incident, dict) else {}
    evidence = evidence if isinstance(evidence, dict) else {}
    body = {
        "incident_summary": workspace_sanitize_external_text(str(incident.get("summary") or incident.get("id") or ""), 240)["text"],
        "detection_time": incident.get("created"),
        "affected_infrastructure": evidence.get("affected") or [],
        "dependency_impact": evidence.get("dependency_impact") or [],
        "probable_root_cause": evidence.get("probable_root_cause"),
        "confirmed_root_cause": evidence.get("confirmed_root_cause"),
        "diagnostic_evidence": evidence.get("diagnostics") or [],
        "executed_actions": evidence.get("executed_actions") or [],
        "failed_actions": evidence.get("failed_actions") or [],
        "verification_outcome": evidence.get("verification_outcome") or "unknown",
        "stability_results": evidence.get("stability") or {},
        "remaining_risks": evidence.get("remaining_risks") or [],
        "related_incidents": evidence.get("related") or [],
        "recommended_permanent_solution": evidence.get("permanent_solution"),
        "closed_because_execution_returned_success": False,
        "secrets_redacted": True,
    }
    digest = hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()
    return {"preview": body, "digest": digest, "submitted": False, "write_enabled": os.environ.get("INFRAOPS_JIRA_WRITE_ENABLED") == "1", "authority": "none"}


def jira_update_record_comment(database, issue_key, digest, now=None):
    workspace_ensure_schema(database)
    stamp = time.time() if now is None else now
    with workspace_sqlite(database) as db, db:
        row = db.execute("SELECT digest FROM workspace_jira_comments WHERE issue_key=? AND digest=?", (issue_key, digest)).fetchone()
        if row:
            return {"duplicate": True, "submitted": False, "authority": "none"}
        db.execute("INSERT INTO workspace_jira_comments(issue_key,digest,created) VALUES (?,?,?)", (issue_key, digest, stamp))
    write = os.environ.get("INFRAOPS_JIRA_WRITE_ENABLED") == "1" and os.environ.get("INFRAOPS_JIRA_ENABLED") == "1"
    return {"duplicate": False, "submitted": False, "write_permitted": write, "preview_only": True, "authority": "none"}
