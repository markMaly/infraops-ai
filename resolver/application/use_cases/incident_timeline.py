"""Unified chronological incident timeline with correlation and evidence."""
import json

from resolver.event_timeline import event_timeline
from resolver.application.ports.workspace_store import workspace_port_ensure_schema as workspace_ensure_schema, workspace_port_replay_events as workspace_replay_events, workspace_port_sqlite as workspace_sqlite

PHASE_KIND = {
    "detected": "alert_received",
    "diagnosing": "incident_created",
    "planning": "root_cause_hypothesis",
    "resolving": "execution_started",
    "verifying": "verification_started",
    "resolved": "incident_resolved",
}


def unified_incident_timeline(database, *, incident=None, since=None, until=None, limit=200, kind=None):
    import time
    until = time.time() if until is None else until
    since = until - 86400 if since is None else since
    base = event_timeline(database, since, until, limit=min(limit, 500))
    entries = []
    for item in base.get("events") or []:
        mapped = PHASE_KIND.get(str(item.get("phase") or ""), item.get("kind"))
        entries.append({
            "kind": mapped,
            "source": "resolver_journal" if item.get("kind") == "incident_phase" else item.get("kind"),
            "timestamp": item.get("ts"),
            "incident": item.get("incident"),
            "correlation_id": item.get("incident"),
            "causation_id": None,
            "evidence": {k: v for k, v in item.items() if k not in ("ts",)},
            "authority": "none",
        })
    workspace_ensure_schema(database)
    for event in workspace_replay_events(database, after_sequence=0, limit=200):
        mapped = {
            "preference.changed": "preference_changed",
            "jira.knowledge_synced": "jira_issue_linked",
            "incident.history_indexed": "historical_match_found",
            "resolution.recommended": "recommendation_generated",
            "resolution.accepted": "action_approved",
            "resolution.rejected": "action_rejected",
            "resolution.executed": "execution_completed",
            "resolution.verified": "verification_started",
            "resolution.failed": "execution_completed",
            "problem.recurring_detected": "problem_created",
            "recommendation.proactive": "recommendation_generated",
        }.get(event["type"], event["type"])
        entries.append({
            "kind": mapped,
            "source": event.get("source"),
            "timestamp": event.get("observed_at"),
            "incident": event.get("subject"),
            "correlation_id": event.get("correlation_id"),
            "causation_id": event.get("causation_id"),
            "evidence": event.get("payload") or {},
            "sequence": event.get("sequence"),
            "authority": "none",
        })
    with workspace_sqlite(database) as db:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "adaptive_stability" in tables:
            try:
                for row in db.execute("SELECT incident, checkpoint, observed, state FROM adaptive_stability"):
                    entries.append({
                        "kind": "stability_checkpoint",
                        "source": "adaptive_stability",
                        "timestamp": row["observed"] if not isinstance(row, tuple) else row[2],
                        "incident": row["incident"] if not isinstance(row, tuple) else row[0],
                        "correlation_id": row["incident"] if not isinstance(row, tuple) else row[0],
                        "causation_id": None,
                        "evidence": {"checkpoint": row["checkpoint"] if not isinstance(row, tuple) else row[1], "state": row["state"] if not isinstance(row, tuple) else row[3]},
                        "authority": "none",
                    })
            except Exception:
                pass
        if "jira_delivery" in tables:
            try:
                for row in db.execute("SELECT incident, issue_key, updated, state FROM jira_delivery"):
                    entries.append({
                        "kind": "jira_issue_linked",
                        "source": "jira_delivery",
                        "timestamp": row["updated"] if not isinstance(row, tuple) else row[2],
                        "incident": row["incident"] if not isinstance(row, tuple) else row[0],
                        "correlation_id": row["incident"] if not isinstance(row, tuple) else row[0],
                        "causation_id": None,
                        "evidence": {"issue_key": row["issue_key"] if not isinstance(row, tuple) else row[1], "state": row["state"] if not isinstance(row, tuple) else row[3]},
                        "authority": "none",
                    })
            except Exception:
                pass
    if incident:
        entries = [row for row in entries if row.get("incident") in (incident, None) or row.get("correlation_id") == incident]
    if kind:
        entries = [row for row in entries if row.get("kind") == kind]
    entries = [row for row in entries if row.get("timestamp") is None or since <= float(row["timestamp"]) <= until]
    entries.sort(key=lambda row: (-(row.get("timestamp") or 0), str(row.get("kind") or "")))
    return {
        "events": entries[:limit],
        "filter": {"incident": incident, "kind": kind, "since": since, "until": until},
        "authority": "none",
    }
