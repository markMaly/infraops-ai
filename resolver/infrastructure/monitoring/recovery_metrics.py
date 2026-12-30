"""Low-cardinality recovery metrics."""
import sqlite3
from contextlib import closing

from resolver.domain.contracts.observation_clock import finite_measurement
from resolver.infrastructure.persistence.recovery_memory import _adaptive_sqlite, adaptive_learning_stats, adaptive_recovery_ensure_schema

def adaptive_metrics_snapshot(database, now=None):
    stats = adaptive_learning_stats(database, now)
    pending = 0
    lookup_failures = 1 if stats.get("memory_status") == "MEMORY_UNAVAILABLE" else 0
    try:
        with closing(_adaptive_sqlite(database)) as db:
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='adaptive_stability'").fetchone():
                pending = db.execute("SELECT COUNT(*) FROM adaptive_stability WHERE projection='pending'").fetchone()[0]
            decisions = db.execute("SELECT decision,COUNT(*) FROM adaptive_decisions GROUP BY decision").fetchall() if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='adaptive_decisions'").fetchone() else []
    except sqlite3.Error:
        lookup_failures = 1
        decisions = []
    return {
        "decisions": {name: count for name, count in decisions},
        "verified_recoveries": stats["verified_recoveries"],
        "stable_recoveries": stats["stable_recoveries"],
        "relapses": int((stats["relapse_rate"] or 0) * (stats["sample_size"] or 0)),
        "memory_lookup_failures": lookup_failures,
        "suppressed_repeats": stats["suppressed_repeats"],
        "escalations": 0,
        "pending_stability": pending,
        "recovery_duration_median": stats["median_recovery_seconds"],
        "authority": "none",
    }

def render_adaptive_prometheus(snapshot):
    snapshot = snapshot if isinstance(snapshot, dict) else {}
    lines = []
    gauges = (
        ("infraops_adaptive_verified_recoveries", snapshot.get("verified_recoveries") or 0, "Independently verified adaptive recoveries."),
        ("infraops_adaptive_stable_recoveries", snapshot.get("stable_recoveries") or 0, "Recoveries that remained stable through the observation window."),
        ("infraops_adaptive_relapses", snapshot.get("relapses") or 0, "Verified repairs that relapsed inside the observation window."),
        ("infraops_adaptive_memory_lookup_failures", snapshot.get("memory_lookup_failures") or 0, "Adaptive memory lookups that failed closed."),
        ("infraops_adaptive_suppressed_repeats", snapshot.get("suppressed_repeats") or 0, "Repeated unsuccessful repairs suppressed."),
        ("infraops_adaptive_pending_stability", snapshot.get("pending_stability") or 0, "Pending post-repair stability observations."),
        ("infraops_adaptive_recovery_duration_median_seconds", snapshot.get("recovery_duration_median") or 0, "Median verified recovery duration in seconds."),
    )
    for name, value, help_text in gauges:
        lines.append("# HELP %s %s" % (name, help_text))
        lines.append("# TYPE %s gauge" % name)
        lines.append("%s %s" % (name, value if finite_measurement(value) else 0))
    for decision, count in sorted((snapshot.get("decisions") or {}).items()):
        if decision in DECISIONS:
            lines.append('infraops_adaptive_decisions{decision="%s"} %s' % (decision, int(count)))
    return "\n".join(lines) + "\n"
