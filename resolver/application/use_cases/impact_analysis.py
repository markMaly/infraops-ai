"""Dependency-aware impact simulation. Predictions are not observed facts."""
from resolver.domain.dependencies.evaluation import (
    dependency_impact,
    dependency_redundancy,
    dependency_shared_upstream,
    dependency_what_if,
)


def impact_analysis_simulate(graph, health, target, *, action="restart"):
    graph = graph if isinstance(graph, dict) else {"nodes": [], "edges": []}
    health = health if isinstance(health, dict) else {}
    observed = {
        "target": target,
        "target_health": health.get(target, "UNKNOWN"),
        "facts_are_observed": True,
    }
    impact = {}
    shared = {}
    redundancy = {}
    what_if = {}
    try:
        impact = dependency_impact(graph, [target], health) if target else {}
    except Exception:
        impact = {"status": "UNKNOWN", "reason": "impact_unavailable"}
    try:
        shared = dependency_shared_upstream(graph, health)
    except Exception:
        shared = {}
    try:
        redundancy = dependency_redundancy(graph, target, health) if target else {}
    except Exception:
        redundancy = {"status": "UNKNOWN"}
    try:
        what_if = dependency_what_if(graph, "dependents", [target] if target else [], health)
    except Exception:
        what_if = {"status": "UNKNOWN"}
    dependents = []
    if isinstance(impact, dict):
        dependents = impact.get("affected") or impact.get("dependents") or impact.get("impacted") or []
    prediction = {
        "action": action,
        "question": "What happens if I restart this service?",
        "dependents": dependents,
        "healthy_alternative": redundancy.get("healthy_alternative") or redundancy.get("alternatives") or redundancy.get("standby"),
        "could_create_additional_incidents": bool(dependents) and action in ("restart", "stop"),
        "downtime_free_possible": bool(redundancy.get("redundant") or redundancy.get("healthy_alternative")),
        "prediction": True,
        "observed_fact": False,
        "live_state_mutated": False,
        "execution_authorized": False,
    }
    return {
        "observed": observed,
        "prediction": prediction,
        "shared_upstream": shared,
        "what_if": what_if,
        "distinguishes_facts_from_predictions": True,
        "authority": "none",
        "simulation_only": True,
    }


def impact_analysis_root_cause(graph, unhealthy_ids, health=None):
    graph = graph if isinstance(graph, dict) else {"nodes": [], "edges": []}
    health = health if isinstance(health, dict) else {}
    unhealthy = [item for item in (unhealthy_ids or []) if item]
    shared = {}
    try:
        shared = dependency_shared_upstream(graph, {**health, **{node: "FAILED" for node in unhealthy}})
    except Exception:
        shared = {}
    probable = None
    explanation = []
    if isinstance(shared, dict):
        probable = shared.get("shared") or shared.get("upstream") or shared.get("root")
        if isinstance(probable, list) and probable:
            probable = probable[0]
    if not probable:
        # Prefer a failed node that others depend on.
        parents = {}
        for edge in graph.get("edges") or []:
            if edge.get("rel_type") in (None, "CONNECTED_TO"):
                continue
            parents.setdefault(edge.get("source"), []).append(edge.get("target"))
        scores = {}
        for node in unhealthy:
            for parent in parents.get(node, []):
                scores[parent] = scores.get(parent, 0) + 1
        if scores:
            probable = sorted(scores.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
            explanation.append("Multiple unhealthy dependents share upstream " + str(probable))
    dns_nodes = [n.get("id") for n in graph.get("nodes") or [] if "dns" in str(n.get("id") or n.get("label") or "").lower() or str(n.get("node_type") or "").lower() in ("dns", "technitium")]
    for dns in dns_nodes:
        if health.get(dns) in ("FAILED", "DOWN", "UNHEALTHY") or dns in unhealthy:
            probable = dns
            explanation.append("DNS is unavailable in current evidence")
            break
    cycles = False
    try:
        from resolver.domain.dependencies.evaluation import dependency_recovery_plan
        plan = dependency_recovery_plan(graph, unhealthy)
        cycles = plan.get("automatic_progression") is False and "cycle" in str(plan).lower()
    except Exception:
        plan = {}
    return {
        "probable_root_cause": probable,
        "grouped_symptoms": unhealthy,
        "explanation": explanation or ["Root cause remains unknown from current evidence"],
        "avoid_downstream_restarts": bool(probable),
        "cycles_detected": cycles,
        "observed_facts": {"unhealthy": unhealthy, "health": health},
        "prediction": False,
        "authority": "none",
        "recovery_plan": plan if isinstance(plan, dict) else {},
    }
