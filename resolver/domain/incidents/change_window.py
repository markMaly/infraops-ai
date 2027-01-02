"""Change correlation. A recent change is not treated as the cause by itself."""


def change_correlate(changes, *, incident_started, window_seconds=3600, supporting_evidence=None):
    window = int(window_seconds or 3600)
    started = float(incident_started or 0)
    evidence = [item for item in (supporting_evidence or []) if item]
    rows = []
    for change in changes or []:
        if not isinstance(change, dict):
            continue
        stamp = change.get("timestamp")
        if type(stamp) not in (int, float):
            continue
        delta = started - float(stamp)
        if delta < 0 or delta > window:
            continue
        related = bool(evidence) and bool(change.get("service") or change.get("affected"))
        rows.append({
            "change": change.get("kind") or change.get("id") or "change",
            "timestamp": stamp,
            "service": change.get("service"),
            "deployment": change.get("deployment"),
            "rollback": change.get("rollback"),
            "seconds_before_incident": round(delta, 1),
            "relationship": "supported" if related else "unconfirmed",
            "causation_assumed": False,
            "supporting_evidence": evidence if related else [],
        })
    rows.sort(key=lambda row: row["seconds_before_incident"])
    return {
        "window_seconds": window,
        "changes": rows,
        "last_known_healthy": None if not rows else {"before": rows[0]["timestamp"]},
        "most_recent_change_assumed_cause": False,
        "authority": "none",
    }
