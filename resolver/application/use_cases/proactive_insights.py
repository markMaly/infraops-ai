"""Evidence-based proactive recommendations with notification-storm controls."""
import time

from resolver.application.use_cases.workspace_events import workspace_publish_event
from resolver.application.ports.workspace_store import workspace_port_ensure_schema as workspace_ensure_schema, workspace_port_sqlite as workspace_sqlite

_PROACTIVE_LAST_NOTICE = {}


def proactive_insights_collect(database, *, metrics=None, now=None, cooldown_seconds=900):
    workspace_ensure_schema(database)
    stamp = time.time() if now is None else now
    metrics = metrics if isinstance(metrics, dict) else {}
    insights = []

    def add(kind, observed, window, coverage, uncertainty, impact, action, severity="warning"):
        key = kind + ":" + str(observed.get("subject") or "")
        last = _PROACTIVE_LAST_NOTICE.get(key)
        if last and stamp - last < cooldown_seconds:
            return
        if coverage is None or coverage < 0.5:
            return
        _PROACTIVE_LAST_NOTICE[key] = stamp
        item = {
            "kind": kind,
            "observed_trend": observed,
            "observation_window": window,
            "data_coverage": coverage,
            "prediction_uncertainty": uncertainty,
            "potential_impact": impact,
            "recommended_preventive_action": action,
            "severity": severity,
            "prediction": True,
            "suppressed_insufficient_data": False,
            "authority": "none",
        }
        insights.append(item)
        workspace_publish_event(database, "recommendation.proactive", key, {"kind": kind, "severity": severity}, now=stamp)

    disk = metrics.get("disk_used_ratio")
    if isinstance(disk, (int, float)) and metrics.get("disk_samples", 0) >= 3:
        if disk >= 0.85:
            add("disk_capacity", {"subject": metrics.get("disk_subject") or "disk", "used_ratio": disk}, "recent_samples", min(1.0, metrics.get("disk_samples", 0) / 6), "medium", "storage_exhaustion", "inspect_capacity_and_retention", "high")
    dns_latency = metrics.get("dns_latency_ms")
    if isinstance(dns_latency, (int, float)) and metrics.get("dns_samples", 0) >= 5:
        if dns_latency >= 200:
            add("dns_latency", {"subject": "dns", "latency_ms": dns_latency}, "recent_probes", min(1.0, metrics["dns_samples"] / 10), "medium", "name_resolution_degradation", "diagnose_dns", "warning")
    restarts = metrics.get("container_restarts")
    if type(restarts) is int and restarts >= 3:
        add("container_restarts", {"subject": metrics.get("container") or "container", "restarts": restarts}, "observation_window", 1.0, "low", "service_instability", "inspect_container_health", "warning")
    freq = metrics.get("incident_frequency")
    if type(freq) is int and freq >= 3:
        add("incident_frequency", {"subject": metrics.get("service") or "service", "count": freq}, "recurrence_window", 1.0, "medium", "recurring_outage", "open_problem_review", "high")
    wan = metrics.get("wan_failovers")
    if type(wan) is int and wan >= 2:
        add("wan_failover", {"subject": "wan", "failovers": wan}, "observation_window", 1.0, "medium", "connectivity_instability", "inspect_failover_state", "warning")

    with workspace_sqlite(database) as db:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "di_edges" in tables:
            try:
                edge_count = db.execute("SELECT COUNT(*) FROM di_edges").fetchone()[0]
                node_count = db.execute("SELECT COUNT(*) FROM di_nodes").fetchone()[0] if "di_nodes" in tables else 0
                if node_count >= 2 and edge_count >= 1:
                    add("single_point_of_failure", {"subject": "dependency_graph", "nodes": node_count, "edges": edge_count}, "persisted_graph", 1.0, "high", "shared_dependency_risk", "review_redundancy", "warning")
            except Exception:
                pass
        if "recovery_experience" in tables:
            fails = db.execute("SELECT COUNT(*) FROM recovery_experience WHERE verification_result IN ('VERIFIED_FAILURE','RELAPSED')").fetchone()[0]
            total = db.execute("SELECT COUNT(*) FROM recovery_experience").fetchone()[0]
            if total >= 3 and fails / total >= 0.5:
                add("declining_recovery_success", {"subject": "recovery", "failures": fails, "total": total}, "recovery_memory", 1.0, "medium", "repeated_failed_recovery", "diagnose_first", "high")

    grouped = {}
    for item in insights:
        grouped.setdefault(item["severity"], []).append(item)
    return {
        "insights": insights,
        "grouped": grouped,
        "insufficient_data_suppressed": True,
        "notification_storm_controls": {"deduplicated": True, "cooldown_seconds": cooldown_seconds},
        "authority": "none",
        "invented": False,
    }
