"""Rank resolution candidates from current evidence, dependencies, and history."""
from resolver.application.use_cases.incident_similarity import incident_similarity_match
from resolver.application.use_cases.recovery_evidence import recovery_evidence_lookup
from resolver.application.use_cases.workspace_events import workspace_publish_event
from resolver.domain.recovery.ranking import resolution_rank_candidates


def resolution_ranking_for_incident(database, incident, *, graph=None, health=None, now=None):
    incident = incident if isinstance(incident, dict) else {}
    fingerprint = incident.get("fingerprint") or incident.get("id") or ""
    history = incident_similarity_match(database, incident)
    memory = recovery_evidence_lookup(database, fingerprint, now=now)
    evidence = {
        "healthy_target": incident.get("healthy") is True,
        "shared_upstream": bool(incident.get("shared_upstream")),
        "jira_available": incident.get("jira_available", True),
    }
    service = str(incident.get("service") or "").lower()
    candidates = []
    if service in ("dns", "technitium") or "dns" in str(incident.get("symptoms") or "").lower():
        candidates.append({
            "action": "diagnose_dns",
            "reasoning": "DNS diagnostics first when DNS symptoms or shared DNS dependency are present.",
            "supporting_evidence": ["current_symptoms"],
            "current_evidence": True,
            "diagnoses_root_cause": True,
            "historical_successes": memory["historical_successes"],
            "historical_failures": memory["historical_failures"],
            "comparable_incidents": memory["comparable_incidents"],
            "risk": "low",
            "expected_impact": "observe",
            "preconditions": ["technitium_enrolled_or_dns_probe"],
            "rollback": "not_applicable",
            "verification_plan": "dns_probe_then_reevaluate_dependents",
        })
    if incident.get("shared_upstream"):
        candidates.append({
            "action": "investigate_upstream",
            "reasoning": "Shared upstream dependency is a probable root cause; avoid downstream restarts.",
            "supporting_evidence": ["dependency_graph"],
            "current_evidence": True,
            "diagnoses_root_cause": True,
            "downstream_restart": False,
            "risk": "low",
            "expected_impact": "observe",
        })
        candidates.append({
            "action": "restart_downstream",
            "reasoning": "Downstream restart is deprioritized while a shared upstream remains unhealthy.",
            "supporting_evidence": [],
            "downstream_restart": True,
            "conflicts_with_current_evidence": True,
            "risk": "medium",
            "expected_impact": "restart_target_only",
        })
    hist_action = None
    if history.get("matches"):
        top = history["matches"][0]
        hist_action = top.get("previous_resolution") or "review_historical_match"
        current_dns_healthy = incident.get("dns_healthy")
        contradicts = current_dns_healthy is True and "dns" in str(top.get("summary") or "").lower()
        candidates.append({
            "action": hist_action,
            "reasoning": "Historical match is advisory and yields to current verified evidence.",
            "supporting_evidence": top.get("reasons") or [],
            "historical_successes": memory["historical_successes"],
            "historical_failures": memory["historical_failures"],
            "comparable_incidents": max(memory["comparable_incidents"], 1),
            "conflicts_with_current_evidence": contradicts or incident.get("history_contradicts_current") is True,
            "requires_history": True,
            "risk": "low",
        })
    if memory["historical_failures"] >= 3:
        candidates.append({
            "action": incident.get("last_action") or "repeat_previous_recovery",
            "reasoning": "Repeated failed recovery is deprioritized or blocked.",
            "historical_successes": memory["historical_successes"],
            "historical_failures": memory["historical_failures"],
            "comparable_incidents": memory["comparable_incidents"],
            "risk": "medium",
        })
    if not candidates:
        candidates.append({
            "action": "diagnose_first",
            "reasoning": "Insufficient specialized evidence; diagnose before any state change.",
            "supporting_evidence": [],
            "confidence_classification": "INSUFFICIENT_EVIDENCE",
            "risk": "low",
            "expected_impact": "observe",
        })
    latest = (memory.get("experience") or [{}])[0] if memory.get("experience") else {}
    recency_days = None
    if latest.get("aged") is True:
        recency_days = 91
    elif latest:
        recency_days = 1
    for candidate in candidates:
        candidate.setdefault("historical_successes", memory["historical_successes"])
        candidate.setdefault("historical_failures", memory["historical_failures"])
        candidate.setdefault("comparable_incidents", memory["comparable_incidents"])
        candidate.setdefault("estimated_duration_seconds", latest.get("recovery_seconds"))
        candidate.setdefault("recurrence", latest.get("recurrence"))
        candidate.setdefault("recency_days", recency_days)
        candidate.setdefault("context_similarity", 1.0 if candidate.get("current_evidence") else 0.4)
    ranked = resolution_rank_candidates(candidates, current_evidence=evidence)
    workspace_publish_event(
        database,
        "resolution.recommended",
        str(incident.get("id") or fingerprint or "incident"),
        {"top": ranked[0]["action"] if ranked else None, "count": len(ranked)},
        now=now,
    )
    return {
        "candidates": ranked,
        "history": history,
        "memory": memory,
        "unknown_or_insufficient": all(
            c["confidence_classification"] in ("UNKNOWN", "INSUFFICIENT_EVIDENCE") for c in ranked
        ) if ranked else True,
        "execution_authorized": False,
        "authority": "none",
        "graph_consulted": bool(graph),
        "health_consulted": health is not None,
    }
