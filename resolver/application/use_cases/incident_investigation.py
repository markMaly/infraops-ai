"""Incident investigation on the existing correlator, RCA engine, and recovery policy.

This module does not create a second decision engine or event bus. AI may be
consulted only after deterministic evidence is assembled, and never authorizes
execution.
"""
import json
import os
import time
import uuid

from resolver.application.services.recovery_settings import adaptive_recovery_config, adaptive_recovery_mode
from resolver.application.use_cases.impact_analysis import impact_analysis_root_cause, impact_analysis_simulate
from resolver.application.use_cases.incident_cluster_lifecycle import (
    incident_cluster_apply_overrides,
    incident_cluster_load_overrides,
)
from resolver.application.use_cases.incident_correlation_facade import correlate_open_incidents
from resolver.application.use_cases.incident_evidence_collection import incident_evidence_collect_live
from resolver.application.use_cases.incident_similarity import incident_similarity_match
from resolver.application.use_cases.jira_history import jira_history_search_local
from resolver.application.use_cases.recovery_evidence import recovery_evidence_lookup
from resolver.application.use_cases.resolution_ranking import resolution_ranking_for_incident
from resolver.application.use_cases.workspace_events import workspace_publish_event
from resolver.application.ports.workspace_store import workspace_port_ensure_schema as workspace_ensure_schema, workspace_port_sqlite as workspace_sqlite
from resolver.domain.incidents.change_window import change_correlate
from resolver.domain.incidents.log_signatures import log_analyze
from resolver.domain.incidents.rca import causal_reads_from_assessment
from resolver.domain.recovery.autonomy_modes import RECOVERY_LIFECYCLE, autonomy_canonical_mode
from resolver.domain.recovery.decisions import adaptive_recovery_decide
from resolver.domain.workspace.untrusted_input import workspace_sanitize_external_text, workspace_text_contains_command
from resolver.rca_engine import rca_assess


def _change_window_seconds(environ=None):
    env = os.environ if environ is None else environ
    raw = env.get("INFRAOPS_CHANGE_INVESTIGATION_WINDOW_SECONDS")
    try:
        value = int(raw) if raw not in (None, "") else 3600
    except (TypeError, ValueError):
        value = 3600
    return value if 60 <= value <= 86400 else 3600


def _load_open_incidents(database, environment, extra_ids=None):
    rows = []
    extra = {str(item) for item in (extra_ids or []) if item}
    with workspace_sqlite(database) as db:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "incidents" not in tables:
            return rows
        for row in db.execute("SELECT id, event, state, created, updated FROM incidents ORDER BY updated DESC LIMIT 500"):
            state = str(row["state"] or "").lower()
            if state in ("resolved", "closed", "test") and str(row["id"]) not in extra:
                continue
            event = {}
            try:
                event = json.loads(row["event"]) if isinstance(row["event"], str) else {}
            except Exception:
                event = {}
            labels = event.get("labels") if isinstance(event.get("labels"), dict) else {}
            if environment and labels.get("environment") not in (None, "", "default", environment):
                continue
            rows.append({
                "id": row["id"],
                "state": row["state"],
                "created": row["created"],
                "updated": row["updated"],
                "observed": row["updated"] or row["created"],
                "fingerprint": labels.get("fingerprint") or labels.get("alertname") or row["id"],
                "summary": labels.get("alertname") or row["id"],
                "event": event,
                "labels": labels,
                "severity": labels.get("severity"),
                "service": labels.get("service"),
            })
    return rows


def _graph(database):
    if "dependency_graph_load" not in globals():
        return {"nodes": [], "edges": []}
    try:
        return dependency_graph_load(database) or {"nodes": [], "edges": []}
    except Exception:
        return {"nodes": [], "edges": []}


def _parents(graph):
    parents = {}
    for edge in (graph or {}).get("edges") or []:
        source = edge.get("source")
        target = edge.get("target")
        if source and target:
            parents.setdefault(str(source), []).append(str(target))
    return parents


def _confidence(evidence):
    count = len([item for item in evidence or [] if item])
    if count <= 0:
        return {"assessment": "UNKNOWN", "sample_size": 0, "fabricated": False}
    if count < 3:
        return {"assessment": "INSUFFICIENT_EVIDENCE", "sample_size": count, "fabricated": False}
    return {"assessment": "SUPPORTED", "sample_size": count, "fabricated": False}


def _tiered_analysis(evidence_ready, memory_hits, jira_hits, ai_requested, local_ai, external_ai):
    tiers = [
        {"tier": 1, "name": "deterministic", "used": True, "available": True},
        {"tier": 2, "name": "memory_and_jira", "used": bool(memory_hits or jira_hits), "available": True},
        {"tier": 3, "name": "local_ai", "used": False, "available": bool(local_ai)},
        {"tier": 4, "name": "external_ai", "used": False, "available": bool(external_ai)},
    ]
    if ai_requested and local_ai and evidence_ready:
        tiers[2]["used"] = True
    elif ai_requested and external_ai and evidence_ready:
        tiers[3]["used"] = True
    return {
        "tiers": tiers,
        "ai_required": False,
        "ai_unavailable_blocks_investigation": False,
        "execution_authorization_cached": False,
    }


def incident_investigation_run(database, *, user_id, environment="default", incident_id=None, logs=None, changes=None, now=None, ai_requested=False):
    workspace_ensure_schema(database)
    stamp = time.time() if now is None else now
    overrides = incident_cluster_load_overrides(database, environment)
    reopened = []
    for override in overrides:
        if override.get("kind") == "reopen":
            reopened.extend(override.get("member_ids") or [])
    incidents = _load_open_incidents(database, environment, extra_ids=reopened)
    graph = _graph(database)
    correlation = correlate_open_incidents(incidents, now=stamp, dependencies=_parents(graph))
    correlation = incident_cluster_apply_overrides(correlation, overrides)
    selected = next((row for row in incidents if str(row.get("id")) == str(incident_id)), None) if incident_id else (incidents[0] if incidents else None)
    cluster = None
    if selected:
        cluster = next((row for row in correlation.get("clusters") or [] if str(selected.get("id")) in set(row.get("member_ids") or [])), None)
    collected = incident_evidence_collect_live(
        database, selected or {}, environment=environment, logs=logs, changes=changes, now=stamp,
    )
    evidence = list(collected.get("evidence") or [])
    log_report = collected.get("log_report") or log_analyze(logs or [])
    change_report = collected.get("change_report") or change_correlate(
        changes or [], incident_started=(selected or {}).get("observed") or stamp, window_seconds=_change_window_seconds(),
    )
    context = {
        "root_cause_candidates": [],
        "monitoring_evidence": [],
        "log_evidence": {"status": "observed" if log_report["patterns"] else "unavailable", "patterns": []},
        "metric_evidence": {},
        "similar_incidents": [],
        "verified_repairs": [],
        "evidence_ids": [item["id"] for item in evidence],
    }
    assessment = rca_assess(context, [], False)
    reads = causal_reads_from_assessment(str((selected or {}).get("id") or "unknown"), assessment, evidence_ids=tuple(context["evidence_ids"]), now=stamp)
    similarity = incident_similarity_match(database, selected or {})
    jira = []
    try:
        jira = jira_history_search_local(database, (selected or {}).get("summary"), limit=5, environment=environment, user_id=user_id)
    except Exception:
        jira = []
    safe_jira = []
    for issue in jira or []:
        text = workspace_sanitize_external_text(str(issue.get("summary") or issue.get("description") or ""), 400)
        safe_jira.append({
            "key": issue.get("issue_key") or issue.get("key"),
            "summary": text.get("text"),
            "url": issue.get("url"),
            "untrusted": True,
            "executable": False,
            "contains_command_like_text": bool(text.get("contains_command_like_text") or workspace_text_contains_command(str(issue.get("description") or ""))),
        })
    fingerprint = (selected or {}).get("fingerprint") or ""
    memory = recovery_evidence_lookup(database, fingerprint, now=stamp)
    ranking = resolution_ranking_for_incident(database, selected or {}, graph=graph, now=stamp)
    unhealthy = [row.get("service") for row in incidents if row.get("service")]
    root = impact_analysis_root_cause(graph, unhealthy)
    simulation = impact_analysis_simulate(graph, {}, (root or {}).get("probable_root_cause") or (selected or {}).get("service") or "", action="restart")
    cfg = adaptive_recovery_config()
    mode = adaptive_recovery_mode(environ=None)
    decision = adaptive_recovery_decide({
        "mode": autonomy_canonical_mode(mode),
        "emergency_stop": False,
        "upstream_unhealthy": bool((root or {}).get("probable_root_cause")),
        "dependency_unknown": not bool((graph or {}).get("nodes")),
    }, now=stamp)
    candidates = []
    if reads:
        for read in reads:
            candidates.append({
                "root_cause": read.cause,
                "supporting_evidence": list(read.evidence_ids),
                "contradicting_evidence": [],
                "confidence": _confidence(read.evidence_ids),
                "affected_services": unhealthy,
                "blast_radius": len(unhealthy),
                "recommended_investigation": "collect_live_evidence",
                "recommended_recovery": "diagnose_before_action",
                "missing_information": [] if read.evidence_ids else ["independent_health_evidence"],
                "claim_kind": read.claim_kind,
                "causation": "hypothesis" if read.claim_kind != "confirmed" else "confirmed",
            })
    if not candidates:
        candidates.append({
            "root_cause": "UNKNOWN",
            "supporting_evidence": [item["id"] for item in evidence],
            "contradicting_evidence": [],
            "confidence": _confidence([]),
            "affected_services": unhealthy,
            "blast_radius": len(unhealthy),
            "recommended_investigation": "collect_alerts_metrics_and_dependencies",
            "recommended_recovery": None,
            "missing_information": ["metrics", "logs", "dependency_health"],
            "claim_kind": "unknown",
            "causation": "insufficient_evidence",
        })
    lifecycle = "DIAGNOSED" if selected else "DETECTED"
    if cluster and len(cluster.get("member_ids") or []) > 1:
        lifecycle = "CORRELATED" if not selected else "DIAGNOSED"
    plan = {
        "actions": ranking.get("candidates") or [],
        "dependency_order": ["investigate_upstream", "verify_downstream"],
        "restart_healthy_dependents": False,
        "execution_authorized": False,
        "approval_required": True,
    }
    payload = {
        "incident": selected,
        "what_happened": (selected or {}).get("summary") or "No open incident is available.",
        "why": candidates[0]["root_cause"],
        "affected": unhealthy,
        "recommended_next_step": candidates[0]["recommended_investigation"],
        "safe_to_resolve": False,
        "correlation": correlation,
        "cluster": cluster,
        "candidates": candidates,
        "evidence": evidence,
        "evidence_sources": collected.get("sources") or [],
        "missing_evidence": collected.get("missing") or [],
        "logs": log_report,
        "changes": change_report,
        "history": similarity,
        "jira": safe_jira,
        "recovery_memory": {
            "historical_successes": memory.get("historical_successes"),
            "historical_failures": memory.get("historical_failures"),
            "comparable_incidents": memory.get("comparable_incidents"),
            "small_sample": int(memory.get("comparable_incidents") or 0) < 3,
            "executed_is_not_success": True,
        },
        "plan": plan,
        "decision": decision,
        "simulation": simulation,
        "lifecycle": lifecycle,
        "lifecycle_states": list(RECOVERY_LIFECYCLE),
        "autonomy_mode": mode,
        "canonical_mode": autonomy_canonical_mode(mode),
        "default_autonomous_execution": "DISABLED",
        "stability_windows_seconds": {"m5": cfg["checkpoint_m5"], "m30": cfg["checkpoint_m30"]},
        "analysis": _tiered_analysis(bool(evidence), memory.get("comparable_incidents"), safe_jira, ai_requested, False, False),
        "authority": "none",
        "execution_authorized": False,
        "production_go": False,
        "invented_evidence": False,
        "user_id": user_id,
        "environment": environment,
    }
    ident = uuid.uuid4().hex
    with workspace_sqlite(database) as db, db:
        db.execute(
            "INSERT INTO incident_investigations(id,user_id,environment,incident,lifecycle,payload,created) VALUES (?,?,?,?,?,?,?)",
            (ident, user_id, environment or "default", (selected or {}).get("id"), lifecycle, json.dumps(payload, default=str), stamp),
        )
    subject = str((selected or {}).get("id") or ident)
    event_body = {"lifecycle": lifecycle, "environment": environment, "authority": "none", "execution_authorized": False}
    for event_type, occurrence in (
        ("incident.detected", "detected:" + ident),
        ("incident.correlated", "correlated:" + ident),
        ("incident.evidence_updated", "evidence:" + ident),
        ("incident.diagnosis_completed", "diagnosed:" + ident),
        ("recovery.plan_created", "plan:" + ident),
        ("recovery.authorization_evaluated", "authz:" + ident),
        ("knowledge.updated", "knowledge:" + ident),
    ):
        try:
            workspace_publish_event(database, event_type, subject, event_body, now=stamp, occurrence=occurrence)
        except Exception:
            pass
    payload["investigation_id"] = ident
    return payload


def incident_investigation_feedback(database, *, user_id, environment, investigation_id, verdict, note="", now=None):
    allowed = {
        "correct_diagnosis",
        "incorrect_diagnosis",
        "helpful_recommendation",
        "ineffective_recommendation",
        "successful_manual_recovery",
        "temporary_workaround",
        "permanent_resolution",
    }
    if verdict not in allowed:
        raise ValueError("invalid_feedback")
    stamp = time.time() if now is None else now
    workspace_ensure_schema(database)
    clean = workspace_sanitize_external_text(note, 500)
    with workspace_sqlite(database) as db, db:
        db.execute(
            "INSERT INTO incident_operator_feedback(id,investigation_id,user_id,environment,verdict,note,created) VALUES (?,?,?,?,?,?,?)",
            (uuid.uuid4().hex, investigation_id, user_id, environment or "default", verdict, clean.get("text"), stamp),
        )
    try:
        workspace_publish_event(database, "operator.feedback_recorded", investigation_id, {"verdict": verdict}, now=stamp)
    except Exception:
        pass
    return {"recorded": True, "verdict": verdict, "permissions_expanded": False, "authority": "none"}


def incident_investigation_postmortem(database, *, user_id, environment, investigation_id, now=None):
    workspace_ensure_schema(database)
    with workspace_sqlite(database) as db:
        row = db.execute(
            "SELECT payload FROM incident_investigations WHERE id=? AND user_id=? AND environment=?",
            (investigation_id, user_id, environment or "default"),
        ).fetchone()
    if row is None:
        return {"ok": False, "reason": "investigation_not_found", "authority": "none"}
    payload = json.loads(row["payload"])
    facts = [item for item in payload.get("evidence") or []]
    hypotheses = [item for item in payload.get("candidates") or [] if item.get("claim_kind") != "confirmed"]
    report = {
        "executive_summary": payload.get("what_happened"),
        "impact": {"affected": payload.get("affected") or [], "verified": bool(facts)},
        "timeline": [{"state": payload.get("lifecycle"), "at": now or time.time()}],
        "root_cause": payload.get("why"),
        "supporting_evidence": facts,
        "hypotheses": hypotheses,
        "recovery_actions": [],
        "failed_attempts": [],
        "lessons_learned": ["Historical success does not authorize execution."],
        "preventive_recommendations": ["Collect independent health evidence before recovery."],
        "related_jira": payload.get("jira") or [],
        "follow_up_tasks": ["Review hypothesis before any change."],
        "facts_distinguished_from_hypotheses": True,
        "jira_published": False,
        "authority": "none",
        "production_go": False,
    }
    stamp = time.time() if now is None else now
    with workspace_sqlite(database) as db, db:
        db.execute(
            "INSERT OR REPLACE INTO incident_postmortems(investigation_id,user_id,environment,payload,created) VALUES (?,?,?,?,?)",
            (investigation_id, user_id, environment or "default", json.dumps(report, default=str), stamp),
        )
    return report


def incident_recovery_lock(database, incident, action, *, owner, now=None):
    workspace_ensure_schema(database)
    stamp = time.time() if now is None else now
    key = str(incident) + ":" + str(action)
    with workspace_sqlite(database) as db, db:
        existing = db.execute("SELECT owner, expires FROM incident_recovery_locks WHERE lock_key=?", (key,)).fetchone()
        if existing and float(existing["expires"] or 0) > stamp and existing["owner"] != owner:
            return {"acquired": False, "reason": "duplicate_recovery_prevented", "authority": "none"}
        db.execute(
            "INSERT OR REPLACE INTO incident_recovery_locks(lock_key,owner,expires,updated) VALUES (?,?,?,?)",
            (key, owner, stamp + 300, stamp),
        )
    return {"acquired": True, "lock_key": key, "authority": "none", "execution_authorized": False}


def incident_intelligence_metrics(database, *, user_id, environment="default"):
    workspace_ensure_schema(database)
    with workspace_sqlite(database) as db:
        investigations = db.execute(
            "SELECT COUNT(*) AS n FROM incident_investigations WHERE user_id=? AND environment=?",
            (user_id, environment or "default"),
        ).fetchone()["n"]
        feedback = db.execute(
            "SELECT COUNT(*) AS n FROM incident_operator_feedback WHERE user_id=? AND environment=?",
            (user_id, environment or "default"),
        ).fetchone()["n"]
    return {
        "investigations": investigations,
        "feedback": feedback,
        "diagnosis_accuracy": None,
        "recovery_success_rate": None,
        "sample_size": investigations,
        "improvement_percent_invented": False,
        "authority": "none",
        "production_go": False,
    }
