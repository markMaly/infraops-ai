"""Dependency refresh, map projection, and change history."""
import sqlite3
from contextlib import closing

from resolver.domain.contracts.observation_clock import observation_time
from resolver.domain.dependencies.evaluation import dependency_criticality
from resolver.domain.dependencies.model import LAYERS, WHAT_IF_QUESTIONS
from resolver.application.ports.dependency_graph import (
    dependency_port_discover as dependency_discover,
    dependency_port_ensure_schema as dependency_intelligence_ensure_schema,
    dependency_port_graph_load as dependency_graph_load,
    dependency_port_graph_persist as dependency_graph_persist,
    dependency_port_open_database as open_dependency_database,
)

def dependency_refresh(database, observations=None, now=None):
    graph = dependency_discover(database, observations, now, allow_network=False)
    persisted = dependency_graph_persist(database, graph, now)
    loaded = dependency_graph_load(database, now)
    changes = []
    try:
        with closing(open_dependency_database(database)) as db:
            dependency_intelligence_ensure_schema(db)
            changes = [dict(zip(("change_type", "subject", "evidence", "observed", "verified"), row)) for row in db.execute("SELECT change_type,subject,evidence,observed,verified FROM di_changes ORDER BY seq DESC LIMIT 50")]
            db.commit()
    except sqlite3.Error:
        changes = []
    note = None
    enrolled = [row for row in changes if row["change_type"] == "device_enrolled" and row["verified"]]
    if enrolled:
        note = "Zistila som zmenu v evidovaných závislostiach. Aktualizácia vychádza z overených pozorovaní, nie z predpokladu."
    return {**loaded, "digest": persisted.get("digest"), "changes": changes, "note_sk": note, "authority": "none"}

def dependency_map_view(database, now=None):
    graph = dependency_graph_load(database, now)
    nodes = []
    for node in graph.get("nodes") or []:
        crit = dependency_criticality(graph, node["id"])
        nodes.append({**node, "criticality": crit["level"], "criticality_reasons": crit["reasons"]})
    return {
        "nodes": nodes,
        "edges": graph.get("edges") or [],
        "filters": ["site", "node_type", "confidence", "rel_type"],
        "what_if_questions": list(WHAT_IF_QUESTIONS),
        "status": graph.get("status"),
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
