"""Historical matching across local incidents and the Jira knowledge index."""
import json

from resolver.application.use_cases.jira_history import jira_history_search_local
from resolver.domain.incidents.similarity import incident_similarity_score
from resolver.application.ports.workspace_store import workspace_port_ensure_schema as workspace_ensure_schema, workspace_port_sqlite as workspace_sqlite


def _local_history(database, limit=50):
    rows = []
    with workspace_sqlite(database) as db:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "resolver_cases" in tables:
            try:
                for row in db.execute("SELECT id, fingerprint FROM resolver_cases LIMIT ?", (limit,)):
                    rows.append({
                        "id": row["id"] if not isinstance(row, tuple) else row[0],
                        "fingerprint": row["fingerprint"] if not isinstance(row, tuple) else row[1],
                        "summary": row["fingerprint"] if not isinstance(row, tuple) else row[1],
                        "source": "local",
                    })
            except Exception:
                pass
        if "incidents" in tables:
            for row in db.execute("SELECT id, event, state FROM incidents ORDER BY updated DESC LIMIT ?", (limit,)):
                event = {}
                raw = row["event"] if not isinstance(row, tuple) else row[1]
                try:
                    event = json.loads(raw) if isinstance(raw, str) else {}
                except Exception:
                    event = {}
                labels = event.get("labels") if isinstance(event.get("labels"), dict) else {}
                rows.append({
                    "id": row["id"] if not isinstance(row, tuple) else row[0],
                    "fingerprint": labels.get("fingerprint") or labels.get("alertname"),
                    "service": labels.get("service") or labels.get("job"),
                    "component": labels.get("instance") or labels.get("device"),
                    "environment": labels.get("environment"),
                    "site": labels.get("site"),
                    "category": labels.get("alertname"),
                    "error_signature": labels.get("signature") or labels.get("alertname"),
                    "symptoms": " ".join(str(v) for v in labels.values() if isinstance(v, str)),
                    "summary": labels.get("alertname") or "",
                    "source": "local",
                    "state": row["state"] if not isinstance(row, tuple) else row[2],
                })
    return rows


def incident_similarity_match(database, current, *, limit=8):
    workspace_ensure_schema(database)
    if not isinstance(current, dict):
        return {"matches": [], "classification": "INSUFFICIENT_EVIDENCE", "authority": "none"}
    matches = []
    for candidate in _local_history(database):
        scored = incident_similarity_score(current, candidate)
        if scored["classification"] in ("STRONG_MATCH", "PARTIAL_MATCH", "WEAK_MATCH"):
            matches.append({
                **scored,
                "source": "local",
                "id": candidate.get("id"),
                "summary": candidate.get("summary"),
                "previous_resolution": candidate.get("previous_resolution"),
                "ticket_closed_is_not_verified_recovery": True,
            })
    query = current.get("service") or current.get("error_signature") or current.get("summary") or current.get("fingerprint")
    for issue in jira_history_search_local(database, query, limit=30, include_inaccessible=False):
        candidate = {
            "fingerprint": None,
            "service": issue.get("service"),
            "environment": issue.get("environment"),
            "summary": issue.get("summary"),
            "symptoms": issue.get("summary") or "",
            "error_signature": None,
        }
        scored = incident_similarity_score(current, candidate)
        if issue.get("service") and current.get("service") and issue.get("service") == current.get("service"):
            scored["score"] += 18
            scored["reasons"] = list(scored["reasons"]) + ["Same DNS service" if issue.get("service") == "dns" else "Same service"]
            if scored["classification"] in ("NO_MATCH", "WEAK_MATCH", "INSUFFICIENT_EVIDENCE"):
                scored["classification"] = "PARTIAL_MATCH"
                scored["matched"] = True
        if scored["matched"] or scored["score"] >= 18:
            matches.append({
                **scored,
                "source": "jira",
                "issue_key": issue.get("issue_key"),
                "summary": issue.get("summary"),
                "status": issue.get("status"),
                "outcome_state": issue.get("outcome_state"),
                "ticket_closed_is_not_verified_recovery": True,
                "verified_recovery": False,
            })
    matches.sort(key=lambda row: (-row["score"], str(row.get("issue_key") or row.get("id") or "")))
    top = matches[: max(1, min(limit, 20))]
    classification = top[0]["classification"] if top else "INSUFFICIENT_EVIDENCE"
    return {
        "matches": top,
        "classification": classification,
        "semantic_matching": False,
        "authority": "none",
        "stale": False,
    }
