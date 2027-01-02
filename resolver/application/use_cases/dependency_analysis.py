"""Dependency refresh, map projection, and change history."""
import sqlite3
from contextlib import closing

from resolver.domain.contracts.observation_clock import observation_time
from resolver.domain.dependencies.evaluation import dependency_adjacency, dependency_recovery_order, dependency_shared_upstream
from resolver.domain.dependencies.model import LAYERS, WHAT_IF_QUESTIONS
from resolver.application.ports.dependency_graph import (
    dependency_port_discover,
    dependency_port_ensure_schema,
    dependency_port_evidence_digest,
    dependency_port_graph_load,
    dependency_port_graph_persist,
    dependency_port_health_project,
    dependency_port_health_snapshot,
    dependency_port_learn_from_history,
    dependency_port_candidate_list,
    dependency_port_history_compare,
    dependency_port_open_database,
    dependency_port_refresh_mark,
    dependency_port_refresh_state,
    dependency_ports_ready,
)

def dependency_refresh(database, observations=None, now=None, max_age=60):
    stamp = observation_time(now)
    ready = dependency_ports_ready()
    if not ready.get("ready"):
        return {"nodes": [], "edges": [], "status": "PORTS_UNAVAILABLE", "missing_ports": ready.get("missing"), "authority": "none"}
    evidence = dependency_port_evidence_digest(database)
    previous = dependency_port_refresh_state(database)
    if observations is None and previous.get("last_refresh") and stamp - float(previous["last_refresh"]) < max_age and previous.get("evidence_digest") == evidence:
        loaded = dependency_port_graph_load(database, stamp)
        health = dependency_port_health_snapshot(database, stamp)
        return {**loaded, "health": health, "reused_snapshot": True, "authority": "none"}
    graph = dependency_port_discover(database, observations, now, allow_network=False)
    if observations is None and not (graph.get("nodes") or graph.get("edges")):
        existing = dependency_port_graph_load(database, stamp)
        if existing.get("nodes"):
            health = dependency_port_health_snapshot(database, stamp)
            dependency_port_refresh_mark(database, dependency_port_evidence_digest(database), stamp)
            return {**existing, "health": health.get("health") if isinstance(health, dict) else {}, "reused_snapshot": True, "authority": "none", "refresh_preserved_graph": True}
    persisted = dependency_port_graph_persist(database, graph, now)
    loaded = dependency_port_graph_load(database, now)
    health = dependency_port_health_project(database, None, stamp, loaded.get("digest") or persisted.get("digest"))
    learned = dependency_port_learn_from_history(database, stamp)
    dependency_port_refresh_mark(database, dependency_port_evidence_digest(database), stamp)
    changes = []
    try:
        with closing(dependency_port_open_database(database)) as db:
            dependency_port_ensure_schema(db)
            changes = [dict(zip(("change_type", "subject", "evidence", "observed", "verified"), row)) for row in db.execute("SELECT change_type,subject,evidence,observed,verified FROM di_changes ORDER BY seq DESC LIMIT 50")]
            db.commit()
    except sqlite3.Error:
        changes = []
    note = None
    enrolled = [row for row in changes if row["change_type"] == "device_enrolled" and row["verified"]]
    if enrolled:
        note = "Zistila som zmenu v evidovaných závislostiach. Aktualizácia vychádza z overených pozorovaní, nie z predpokladu."
    return {**loaded, "digest": persisted.get("digest"), "changes": changes, "note_sk": note, "health": health, "candidates": learned.get("candidates"), "missing_sources": graph.get("missing_sources"), "reused_snapshot": False, "authority": "none"}

def dependency_map_view(database, now=None):
    graph = dependency_port_graph_load(database, now)
    snapshot = dependency_port_health_snapshot(database, now)
    health = snapshot.get("health") if isinstance(snapshot, dict) else {}
    nodes = []
    children, parents, _groups = dependency_adjacency(graph)
    incomplete_by_node = {}
    for edge in graph.get("edges") or []:
        if not isinstance(edge, dict):
            continue
        bad = edge.get("confidence") in ("UNKNOWN", "STALE", "INFERRED")
        for key in ("source", "target"):
            ident = edge.get(key)
            if not ident:
                continue
            incomplete_by_node[ident] = bool(incomplete_by_node.get(ident)) or bad
    for node in graph.get("nodes") or []:
        ident = node["id"]
        dependents = children.get(ident) or ()
        flag = incomplete_by_node.get(ident)
        missing = flag is None or flag
        if missing:
            reasons = ["Topology evidence is incomplete or unverified, so criticality confidence is reduced."]
            level = "UNKNOWN" if not dependents else "HIGH"
        elif len(dependents) >= 4:
            level = "CRITICAL"
            reasons = ["Multiple enrolled dependents require this component."]
        elif len(dependents) >= 2:
            level = "HIGH"
            reasons = ["More than one enrolled dependent uses this component."]
        elif dependents:
            level = "MEDIUM"
            reasons = ["At least one enrolled dependent uses this component."]
        else:
            level = "LOW"
            reasons = ["No enrolled dependents were found on verified edges."]
        if any(edge.get("criticality") == "redundant" for edge in parents.get(ident, ())):
            reasons.append("Some dependencies are enrolled as redundant; redundancy still needs current health evidence.")
        sample = health.get(ident) if isinstance(health, dict) else None
        state = sample.get("state") if isinstance(sample, dict) else "UNKNOWN"
        nodes.append({**node, "criticality": level, "criticality_reasons": reasons, "health": state or "UNKNOWN", "freshness": (sample or {}).get("freshness") or "UNKNOWN"})
    children = parents = incomplete_by_node = snapshot = health = None
    failed = [node["id"] for node in nodes if node.get("health") in ("FAILED", "UNREACHABLE", "DEGRADED")]
    unknown = [node["id"] for node in nodes if node.get("health") in (None, "", "UNKNOWN", "STALE")]
    stamp = observation_time(now)
    history = dependency_port_history_compare(database, stamp - 86400 * 30, stamp + 5)
    return {
        "nodes": nodes,
        "edges": graph.get("edges") or [],
        "filters": ["site", "node_type", "confidence", "rel_type"],
        "what_if_questions": list(WHAT_IF_QUESTIONS),
        "status": graph.get("status"),
        "candidates": dependency_port_candidate_list(database),
        "recovery_order": dependency_recovery_order(graph, failed).get("order") if failed else [],
        "shared_failure": dependency_shared_upstream(graph, failed) if len(failed) >= 2 else {"shared": [], "reason": "fewer_than_two_failures"},
        "blind_spots": unknown,
        "history": history,
        "history_sk": "Porovnanie uložených snímok grafu. Ak snímka chýba, zmenu nevymýšľam.",
        "authority": "none",
        "physical_changes": False,
        "layers": LAYERS,
        "legend": {
            "GREEN": "healthy",
            "YELLOW": "degraded",
            "RED": "confirmed failure",
            "ORANGE": "dependency impacted",
            "BLUE": "recovery",
            "PURPLE": "simulation",
            "GREY": "unknown or stale",
        },
    }
