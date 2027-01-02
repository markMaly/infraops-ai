"""Intelligent operations workspace summary, search, and runtime assembly."""
import json
import os
import time

from resolver.application.use_cases.action_catalog import action_catalog_build
from resolver.application.use_cases.impact_analysis import impact_analysis_root_cause, impact_analysis_simulate
from resolver.application.use_cases.incident_similarity import incident_similarity_match
from resolver.application.use_cases.incident_timeline import unified_incident_timeline
from resolver.application.use_cases.jira_history import jira_history_health, jira_history_search_local, jira_history_sync
from resolver.application.use_cases.proactive_insights import proactive_insights_collect
from resolver.application.use_cases.recurring_problems import recurring_problem_detect, recurring_problem_view
from resolver.application.use_cases.resolution_ranking import resolution_ranking_for_incident
from resolver.application.use_cases.user_preferences import user_preferences_get
from resolver.application.use_cases.workspace_events import workspace_event_snapshot
from resolver.domain.incidents.prioritization import incident_priority_rank
from resolver.application.ports.workspace_store import workspace_port_ensure_schema as workspace_ensure_schema, workspace_port_sqlite as workspace_sqlite


def _parse_incident_event(raw):
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str):
        return {}
    try:
        event = json.loads(raw)
    except Exception:
        return {}
    return event if isinstance(event, dict) else {}


def _parse_incident_labels(raw):
    if isinstance(raw, dict):
        return raw
    if not isinstance(raw, str) or not raw:
        return {}
    try:
        labels = json.loads(raw)
    except Exception:
        return {}
    return labels if isinstance(labels, dict) else {}


def _load_incidents(database, *, include_closed=False, labels_only=False):
    rows = []
    if "incidents_list" in globals():
        try:
            listed = incidents_list()
            if isinstance(listed, list):
                rows.extend(listed)
        except Exception:
            pass
    with workspace_sqlite(database) as db:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not rows and "incidents" in tables:
            if labels_only:
                query = "SELECT id, json_extract(event, '$.labels'), state, created, updated FROM incidents"
            else:
                query = "SELECT id,event,state,created,updated FROM incidents"
            if not include_closed:
                query += " WHERE lower(coalesce(state,'')) NOT IN ('resolved','closed','test')"
            query += " ORDER BY updated DESC"
            try:
                fetched = list(db.execute(query))
            except Exception:
                fetched = None
            if fetched is None:
                query = "SELECT id,event,state,created,updated FROM incidents"
                if not include_closed:
                    query += " WHERE lower(coalesce(state,'')) NOT IN ('resolved','closed','test')"
                query += " ORDER BY updated DESC"
                fetched = list(db.execute(query))
                labels_only = False
            for row in fetched:
                if labels_only:
                    labels = _parse_incident_labels(row[1])
                    rows.append({"id": row["id"], "labels": labels, "event": {"labels": labels}, "state": row["state"], "created": row["created"], "updated": row["updated"]})
                else:
                    rows.append({"id": row["id"], "event": _parse_incident_event(row["event"]), "state": row["state"], "created": row["created"], "updated": row["updated"]})
        if "resolver_cases" in tables:
            columns = {r[1] for r in db.execute("PRAGMA table_info(resolver_cases)")}
            phase_col = "phase" if "phase" in columns else ("state" if "state" in columns else None)
            updated_col = "last_received" if "last_received" in columns else ("updated" if "updated" in columns else None)
            select = "SELECT id, fingerprint"
            if phase_col:
                select += ", " + phase_col
            if updated_col:
                select += ", " + updated_col
            select += " FROM resolver_cases"
            if updated_col:
                select += " ORDER BY " + updated_col + " DESC"
            try:
                seen_ids = {item.get("id") for item in rows}
                for row in db.execute(select):
                    ident = row["id"]
                    if ident not in seen_ids:
                        seen_ids.add(ident)
                        rows.append({
                            "id": ident,
                            "fingerprint": row["fingerprint"],
                            "state": row[phase_col] if phase_col else "detected",
                            "updated": row[updated_col] if updated_col else None,
                            "created": row[updated_col] if updated_col else None,
                            "event": {"labels": {"alertname": row["fingerprint"]}},
                        })
            except Exception:
                pass
    return rows


def _incident_view(row, now):
    labels = row.get("labels") if isinstance(row.get("labels"), dict) else {}
    if not labels:
        event = row.get("event") if isinstance(row.get("event"), dict) else {}
        if isinstance(event.get("labels"), dict):
            labels = event["labels"]
    state = str(row.get("state") or "").lower()
    created = row.get("created") or row.get("updated") or now
    return {
        "id": row.get("id"),
        "state": row.get("state"),
        "fingerprint": row.get("fingerprint") or labels.get("fingerprint") or labels.get("alertname"),
        "service": labels.get("service") or labels.get("job") or row.get("service"),
        "component": labels.get("instance") or labels.get("device"),
        "environment": labels.get("environment") or "default",
        "site": labels.get("site"),
        "severity": labels.get("severity") or row.get("severity") or "warning",
        "category": labels.get("alertname"),
        "error_signature": labels.get("signature") or labels.get("alertname"),
        "symptoms": " ".join(str(v) for v in labels.values() if isinstance(v, str)),
        "summary": labels.get("alertname") or row.get("id"),
        "duration_seconds": max(0, now - float(created)) if created else 0,
        "affected_count": row.get("affected_count") or 1,
        "open": state not in ("resolved", "closed", "test"),
        "fresh": True,
    }


def operations_workspace_summary(database, *, user_id, environment="default", now=None, role="admin"):
    workspace_ensure_schema(database)
    stamp = time.time() if now is None else now
    prefs = user_preferences_get(database, user_id, environment)
    loaded = _load_incidents(database, include_closed=True, labels_only=True)
    incidents = []
    for row in loaded:
        view = _incident_view(row, stamp)
        if not view.get("open"):
            continue
        if environment and view.get("environment") not in (None, "", "default", environment):
            continue
        incidents.append(view)
    open_incidents = incidents
    graph = {"nodes": [], "edges": []}
    health = {}
    if "dependency_graph_load" in globals():
        try:
            graph = dependency_graph_load(database) or graph
        except Exception:
            graph = {"nodes": [], "edges": []}
    if "dependency_health_snapshot" in globals():
        try:
            snap = dependency_health_snapshot(database)
            health = snap.get("health") if isinstance(snap, dict) else {}
        except Exception:
            health = {}
    unhealthy = [node for node, state in (health or {}).items() if str(state).upper() in ("FAILED", "DOWN", "UNHEALTHY", "RED")]
    root = impact_analysis_root_cause(graph, unhealthy or [row.get("service") for row in open_incidents if row.get("service")], health)
    grouped = set(root.get("grouped_symptoms") or [])
    grouped_count = sum(1 for node in (graph.get("nodes") or []) if node.get("id") in grouped) if grouped else 0
    probable = root.get("probable_root_cause")
    for row in open_incidents:
        if probable and row.get("service") and row.get("service") != probable:
            row["dependency_impact"] = 1
            row["shared_upstream"] = True
        row["affected_count"] = max(1, grouped_count or row.get("affected_count") or 1)
    cached_projection = None
    try:
        from resolver.application.use_cases.workspace_projections import workspace_projection_get
        cached_projection = workspace_projection_get(database, "dashboard_summary", environment or "default")
    except Exception:
        cached_projection = None
    rec = {"problems": ((cached_projection or {}).get("payload") or {}).get("problems") or []}
    if not rec["problems"]:
        rec = recurring_problem_detect(database, now=stamp, persist=False, incidents=loaded)
    recurring_keys = {str(item.get("service") or item.get("fingerprint")) for item in rec.get("problems") or []}
    for row in open_incidents:
        row["recurring"] = str(row.get("service") or row.get("fingerprint") or "") in recurring_keys
    ranked = incident_priority_rank(open_incidents, now=stamp)
    # Dashboard GET stays read-only. Projection rebuild belongs to event consumers.
    top = ranked[0] if ranked else None
    history = incident_similarity_match(database, top) if top else {"matches": [], "classification": "INSUFFICIENT_EVIDENCE"}
    ranking = resolution_ranking_for_incident(database, {**(top or {}), "shared_upstream": bool(root.get("probable_root_cause")), "service": (top or {}).get("service") or ("dns" if root.get("probable_root_cause") else None)}, graph=graph, health=health, now=stamp) if top else {"candidates": []}
    problems = recurring_problem_view(database, environment=environment, user_id=user_id, detected=rec)
    insights = proactive_insights_collect(database, now=stamp)
    verified = 0
    similar = len(history.get("matches") or [])
    for match in history.get("matches") or []:
        if match.get("verified_recovery"):
            verified += 1
    recommended = None
    if ranking.get("candidates"):
        recommended = next((c for c in ranking["candidates"] if not c.get("blocked")), ranking["candidates"][0])
    healthy = not open_incidents and not unhealthy
    mode = (prefs.get("preferences") or {}).get("mode") or "SIMPLE"
    components = []
    for node in graph.get("nodes") or []:
        components.append({"id": node.get("id"), "kind": node.get("node_type") or node.get("kind"), "name": node.get("label"), "enrolled": True, "available": True})
    if not components and top:
        components.append({"id": top.get("service") or "dns", "kind": top.get("service") or "technitium", "enrolled": True, "available": True})
    actions = action_catalog_build(components, role=role, mode=mode)
    greeting_name = (prefs.get("preferences") or {}).get("name") or user_id
    return {
        "greeting_name": greeting_name,
        "healthy": healthy,
        "health_statement": "healthy" if healthy else ("unknown" if not incidents and not health else "degraded"),
        "active_incidents": len(open_incidents),
        "probable_root_causes": 1 if root.get("probable_root_cause") else 0,
        "affected_services": len({row.get("service") for row in open_incidents if row.get("service")}),
        "recommended_actions": 1 if recommended else 0,
        "recurring_problems": len(problems.get("problems") or []),
        "highest_priority": None if not top else {
            "id": top.get("id"),
            "title": top.get("summary"),
            "ranking": top.get("ranking"),
            "affected": [row.get("service") for row in open_incidents if row.get("service")],
            "probable_cause": root.get("probable_root_cause"),
            "historical_evidence": {
                "similar_incidents": similar,
                "verified_recoveries": verified,
                "classification": history.get("classification"),
                "invented": False,
            },
            "recommended_action": None if not recommended else recommended.get("action"),
        },
        "incidents": ranked,
        "root_cause": root,
        "resolution": ranking,
        "problems": problems,
        "insights": insights,
        "actions": actions,
        "preferences": prefs,
        "mode": mode,
        "jira": jira_history_health(database, os.environ.get("INFRAOPS_JIRA_PROJECT") or "OPS"),
        "production_go": False,
        "adaptive_recovery_default": "DISABLED",
        "invented_history": False,
        "authority": "none",
        "observed_at": stamp,
        "read_path_business_writes": False,
        "projection_revision": None if not cached_projection else cached_projection.get("revision"),
    }


def operations_workspace_search(database, query, *, limit=20, user_id=None, environment=None):
    workspace_ensure_schema(database)
    q = (query or "").strip().lower()
    results = []
    if not q:
        return {"results": [], "authority": "none"}
    for row in _load_incidents(database):
        view = _incident_view(row, time.time())
        if environment and view.get("environment") not in (None, "", "default", environment):
            continue
        blob = json.dumps(row, default=str).lower()
        if q in blob:
            results.append({"kind": "incident", "id": row.get("id"), "title": str(row.get("id"))})
    for issue in jira_history_search_local(database, query, limit=limit, environment=environment, user_id=user_id):
        results.append({"kind": "jira", "id": issue["issue_key"], "title": issue.get("summary") or issue["issue_key"]})
    if "dependency_graph_load" in globals():
        try:
            graph = dependency_graph_load(database) or {}
            for node in graph.get("nodes") or []:
                hay = " ".join(str(node.get(k) or "") for k in ("id", "label", "site")).lower()
                if q in hay:
                    results.append({"kind": "service", "id": node.get("id"), "title": node.get("label") or node.get("id")})
        except Exception:
            pass
    for action in action_catalog_build([{"id": "dns", "kind": "technitium"}, {"id": "docker", "kind": "docker"}]).get("actions") or []:
        if q in (action.get("purpose") or "").lower() or q in (action.get("id") or ""):
            results.append({"kind": "action", "id": action.get("id"), "title": action.get("purpose")})
    return {"results": results[:limit], "user_id": user_id, "environment": environment, "authority": "none"}


def operations_workspace_simulate_restart(database, target, action="restart"):
    graph = dependency_graph_load(database) if "dependency_graph_load" in globals() else {"nodes": [], "edges": []}
    health = {}
    if "dependency_health_snapshot" in globals():
        snap = dependency_health_snapshot(database)
        health = snap.get("health") if isinstance(snap, dict) else {}
    return impact_analysis_simulate(graph, health, target, action=action)


def operations_workspace_jira_sync(database, client=None, project=None):
    project = project or os.environ.get("INFRAOPS_JIRA_PROJECT") or "OPS"
    if client is None and "resolver_jira_client" in globals():
        try:
            client = resolver_jira_client()
        except Exception:
            client = None
    return jira_history_sync(database, client, project)


def _jira_visibility_map(database, keys):
    keys = [key for key in keys if key]
    if not keys:
        return {}
    placeholders = ",".join("?" for _ in keys)
    with workspace_sqlite(database) as db:
        rows = db.execute(
            "SELECT issue_key, accessible FROM jira_history_issues WHERE issue_key IN (" + placeholders + ")",
            list(keys),
        ).fetchall()
    return {row["issue_key"]: bool(row["accessible"]) for row in rows}


def _candidate_jira_key(payload):
    if not isinstance(payload, dict):
        return None
    key = payload.get("issue_key") or payload.get("jira_problem_key")
    subject = payload.get("subject")
    return key or (subject if isinstance(subject, str) and "-" in subject else None)


def _redact_payload(payload, visibility):
    candidate = _candidate_jira_key(payload)
    if not candidate:
        return payload
    accessible = visibility.get(candidate)
    if accessible is False:
        redacted = dict(payload)
        for field in ("issue_key", "jira_problem_key", "summary", "description", "comments"):
            if field in redacted:
                redacted[field] = None
        redacted["redacted"] = True
        return redacted
    return payload


def _redact_inaccessible_jira(database, payload):
    if not isinstance(payload, dict):
        return payload
    candidate = _candidate_jira_key(payload)
    visibility = _jira_visibility_map(database, [candidate] if candidate else [])
    return _redact_payload(payload, visibility)


def operations_workspace_events(database, cursor=0, *, user_id=None, environment=None):
    snapshot = workspace_event_snapshot(database, after_sequence=cursor, consume=False)
    events = []
    pending = []
    keys = []
    for event in snapshot.get("events") or []:
        payload = {**(event.get("payload") or {}), "subject": event.get("subject")}
        pending.append((event, payload))
        candidate = _candidate_jira_key(payload)
        if candidate:
            keys.append(candidate)
    visibility = _jira_visibility_map(database, keys)
    for event, payload in pending:
        payload = _redact_payload(payload, visibility)
        if environment and isinstance(event.get("payload"), dict) and event["payload"].get("environment") not in (None, "", environment, "default"):
            continue
        events.append({**event, "payload": payload, "user_id": user_id, "environment": environment})
    snapshot["events"] = events
    snapshot["user_id"] = user_id
    snapshot["environment"] = environment
    return snapshot


def operations_workspace_timeline(database, **kwargs):
    user_id = kwargs.pop("user_id", None)
    environment = kwargs.pop("environment", None)
    timeline = unified_incident_timeline(database, **kwargs)
    events = []
    keys = []
    raw_events = list(timeline.get("events") or [])
    for event in raw_events:
        candidate = _candidate_jira_key(event.get("evidence") or {})
        if candidate:
            keys.append(candidate)
    visibility = _jira_visibility_map(database, keys)
    for event in raw_events:
        evidence = _redact_payload(event.get("evidence") or {}, visibility)
        if environment and evidence.get("environment") not in (None, "", "default", environment):
            continue
        events.append({**event, "evidence": evidence})
    timeline["events"] = events
    timeline["user_id"] = user_id
    timeline["environment"] = environment
    return timeline
