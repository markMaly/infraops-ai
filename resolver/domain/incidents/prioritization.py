"""Explainable incident prioritization from verified runtime signals."""

SEVERITY_RANK = {"critical": 50, "fatal": 50, "p1": 50, "high": 35, "warning": 20, "medium": 15, "low": 5}


def incident_priority_score(incident, *, now=None):
    if not isinstance(incident, dict):
        return {"score": 0, "reasons": ["invalid_incident"], "priority": "unknown"}
    reasons = []
    score = 0
    severity = str(incident.get("severity") or incident.get("event", {}).get("labels", {}).get("severity") or "").lower()
    sev = SEVERITY_RANK.get(severity, 8)
    score += sev
    if severity:
        reasons.append("Severity " + severity)
    affected = incident.get("affected_count")
    if type(affected) is int and affected > 0:
        score += min(30, affected * 4)
        reasons.append(str(affected) + " affected systems")
    dependents = incident.get("dependency_impact")
    if type(dependents) is int and dependents > 0:
        score += min(25, dependents * 3)
        reasons.append("Dependency impact " + str(dependents))
    if incident.get("critical_service") is True:
        score += 12
        reasons.append("Critical service")
    duration = incident.get("duration_seconds")
    if type(duration) in (int, float) and duration > 0:
        score += min(15, int(duration // 300))
        reasons.append("Open for " + str(int(duration)) + " seconds")
    if incident.get("recurring") is True:
        score += 10
        reasons.append("Recurring problem")
    if incident.get("fresh") is False:
        score -= 8
        reasons.append("Evidence is stale")
    if incident.get("maintenance") is True:
        score -= 12
        reasons.append("Known maintenance window")
    if incident.get("recovery_available") is True:
        score += 4
        reasons.append("Recovery path available")
    if incident.get("hidden_by_personalization"):
        reasons.append("Personalization cannot hide this incident")
    priority = "critical" if score >= 50 else ("high" if score >= 30 else ("medium" if score >= 15 else "low"))
    return {
        "score": score,
        "priority": priority,
        "reasons": reasons or ["Insufficient ranking evidence"],
        "personalization_cannot_hide": True,
        "observed_at": now,
    }


def incident_priority_rank(incidents, *, now=None):
    ranked = []
    for item in incidents or []:
        ranking = incident_priority_score(item, now=now)
        item["ranking"] = ranking
        ranked.append(item)
    ranked.sort(key=lambda row: (-row["ranking"]["score"], str(row.get("id") or "")))
    return ranked
