"""Collect live incident evidence from existing local stores. Missing sources stay unavailable."""
import json
import time

from resolver.application.ports.workspace_store import (
    workspace_port_ensure_schema as workspace_ensure_schema,
    workspace_port_sqlite as workspace_sqlite,
)
from resolver.domain.incidents.change_window import change_correlate
from resolver.domain.incidents.log_signatures import log_analyze
from resolver.domain.workspace.untrusted_input import workspace_redact_text


_INCIDENT_EVIDENCE_OPTIONAL_TABLES = (
    ("incident_logs", "logs"),
    ("collector_logs", "logs"),
    ("incident_metrics", "metrics"),
    ("metric_samples", "metrics"),
    ("incident_traces", "traces"),
    ("trace_spans", "traces"),
    ("deployments", "changes"),
    ("change_events", "changes"),
    ("configuration_changes", "changes"),
)


def _incident_evidence_tables(db):
    return {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def _incident_evidence_rows(db, sql, args=()):
    try:
        return [dict(row) for row in db.execute(sql, args)]
    except Exception:
        return []


def incident_evidence_collect_live(database, incident, *, environment="default", logs=None, changes=None, now=None):
    workspace_ensure_schema(database)
    stamp = time.time() if now is None else now
    incident = incident if isinstance(incident, dict) else {}
    collected_logs = [workspace_redact_text(str(line), 500) for line in (logs or [])]
    collected_changes = list(changes or [])
    sources = []
    missing = []
    evidence = []
    if incident.get("id"):
        evidence.append({
            "id": "alert:" + str(incident.get("id")),
            "kind": "alert",
            "detail": incident.get("summary") or incident.get("id"),
            "source": "incidents",
        })
        sources.append({"kind": "alerts", "status": "observed", "source": "incidents"})
    else:
        missing.append("alerts")
        sources.append({"kind": "alerts", "status": "unavailable", "source": "incidents"})

    pack = None
    builder = globals().get("build_incident_evidence_pack")
    if callable(builder) and incident:
        try:
            pack = builder(incident, now=stamp)
        except Exception:
            pack = None
    if isinstance(pack, dict) and pack.get("ok") is not False:
        evidence.append({
            "id": "pack:" + str(incident.get("id") or "incident"),
            "kind": "evidence_pack",
            "detail": pack.get("contract") or "ux19_ji_shared_v1",
            "source": "incident_evidence_pack",
        })
        sources.append({"kind": "evidence_pack", "status": "observed", "source": "incident_evidence_pack"})
    else:
        sources.append({"kind": "evidence_pack", "status": "unavailable", "source": "incident_evidence_pack"})

    snapshot = None
    snap_fn = globals().get("incident_evidence_snapshot")
    if callable(snap_fn):
        try:
            snapshot = snap_fn(database, now=stamp)
        except Exception:
            snapshot = None
    if isinstance(snapshot, dict) and snapshot.get("actions"):
        evidence.append({
            "id": "health:snapshot",
            "kind": "metrics",
            "detail": str(len(snapshot.get("actions") or [])) + " health actions",
            "source": "incident_evidence_latest",
        })
        sources.append({"kind": "health", "status": "observed", "source": "incident_evidence_latest"})
    else:
        missing.append("metrics")
        sources.append({"kind": "metrics", "status": "unavailable", "source": "health"})

    with workspace_sqlite(database) as db:
        tables = _incident_evidence_tables(db)
        if "recovery_experience" in tables and incident.get("fingerprint"):
            rows = _incident_evidence_rows(
                db,
                "SELECT id, selected_action, verification_result, execution_result FROM recovery_experience WHERE fingerprint=? ORDER BY created DESC LIMIT 5",
                (incident.get("fingerprint"),),
            )
            if rows:
                sources.append({"kind": "recovery_memory", "status": "observed", "source": "recovery_experience"})
                for row in rows:
                    evidence.append({
                        "id": "recovery:" + str(row.get("id")),
                        "kind": "recovery",
                        "detail": str(row.get("selected_action") or "recovery") + " " + str(row.get("verification_result") or row.get("execution_result") or "unverified"),
                        "source": "recovery_experience",
                        "verified_success": row.get("verification_result") == "VERIFIED_SUCCESS",
                    })
            else:
                sources.append({"kind": "recovery_memory", "status": "empty", "source": "recovery_experience"})
        else:
            missing.append("recovery_memory")
            sources.append({"kind": "recovery_memory", "status": "unavailable", "source": "recovery_experience"})

        if "jira_history_issues" in tables:
            sources.append({"kind": "jira", "status": "available", "source": "jira_history_issues"})
        else:
            missing.append("jira")
            sources.append({"kind": "jira", "status": "unavailable", "source": "jira_history_issues"})

        found_logs = False
        found_traces = False
        found_changes = False
        for table, kind in _INCIDENT_EVIDENCE_OPTIONAL_TABLES:
            if table not in tables:
                continue
            sample = _incident_evidence_rows(db, "SELECT * FROM " + table + " LIMIT 20")
            if not sample:
                continue
            if kind == "logs":
                found_logs = True
                for row in sample:
                    line = row.get("message") or row.get("line") or row.get("text") or ""
                    if line:
                        collected_logs.append(workspace_redact_text(str(line), 500))
                sources.append({"kind": "logs", "status": "observed", "source": table})
            elif kind == "metrics":
                evidence.append({
                    "id": "metrics:" + table,
                    "kind": "metrics",
                    "detail": str(len(sample)) + " samples",
                    "source": table,
                })
                sources.append({"kind": "metrics", "status": "observed", "source": table})
            elif kind == "traces":
                found_traces = True
                evidence.append({
                    "id": "traces:" + table,
                    "kind": "traces",
                    "detail": str(len(sample)) + " spans",
                    "source": table,
                })
                sources.append({"kind": "traces", "status": "observed", "source": table})
            elif kind == "changes":
                found_changes = True
                for row in sample:
                    collected_changes.append({
                        "kind": row.get("kind") or row.get("type") or "change",
                        "timestamp": row.get("timestamp") or row.get("created") or row.get("updated"),
                        "service": row.get("service"),
                        "rollback": row.get("rollback"),
                    })
                sources.append({"kind": "changes", "status": "observed", "source": table})

    if collected_logs:
        if not found_logs:
            sources.append({"kind": "logs", "status": "provided", "source": "investigation_request"})
    else:
        missing.append("logs")
        sources.append({"kind": "logs", "status": "unavailable", "source": "logs"})
    if not found_traces:
        missing.append("traces")
        sources.append({"kind": "traces", "status": "unavailable", "source": "traces"})
    if collected_changes:
        if not found_changes:
            sources.append({"kind": "changes", "status": "provided", "source": "investigation_request"})
    else:
        missing.append("changes")
        sources.append({"kind": "changes", "status": "unavailable", "source": "changes"})

    log_report = log_analyze(collected_logs)
    if log_report["patterns"]:
        evidence.append({
            "id": "logs:signatures",
            "kind": "logs",
            "detail": str(log_report["unique_signatures"]) + " signatures",
            "source": "log_analyze",
        })
    change_report = change_correlate(
        collected_changes,
        incident_started=incident.get("observed") or stamp,
        window_seconds=3600,
    )
    return {
        "evidence": evidence,
        "sources": sources,
        "missing": list(dict.fromkeys(missing)),
        "logs": collected_logs,
        "log_report": log_report,
        "changes": collected_changes,
        "change_report": change_report,
        "invented_evidence": False,
        "raw_logs_forwarded": False,
        "environment": environment or "default",
        "authority": "none",
    }
