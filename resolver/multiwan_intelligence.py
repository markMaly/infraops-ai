"""F73: Multi-WAN intelligence layered on wan_health. Never overwrites Multi-WAN V10 routing."""
from .worker_diagnostics import log_worker_failure
import json
import math
import re
import sqlite3
import time
from contextlib import closing

PREFERRED_ROLES = frozenset(("primary", "backup", "standby"))


def multiwan_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 8:
        raise ValueError("Invalid Multi-WAN enrollment")
    result = {}
    preferred = None
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"id", "role", "wan_health_id", "interface", "marks"}:
            raise ValueError("Invalid Multi-WAN path")
        ident, role, health, iface, marks = (entry[k] for k in ("id", "role", "wan_health_id", "interface", "marks"))
        valid = lambda v: isinstance(v, str) and bool(re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}", v))
        if not valid(ident) or ident in result or role not in PREFERRED_ROLES or not valid(health) or not valid(iface):
            raise ValueError("Invalid Multi-WAN identity")
        if not isinstance(marks, list) or len(marks) > 16 or any(not valid(m) for m in marks) or len(set(marks)) != len(marks):
            raise ValueError("Invalid routing marks")
        if role == "primary":
            if preferred is not None:
                raise ValueError("Only one preferred WAN allowed")
            preferred = ident
        result[ident] = dict(entry)
    if preferred is None:
        raise ValueError("Preferred WAN required")
    return result


def evaluate_path_quality(metrics):
    """Classify path quality from independently measured samples. Missing data stays unknown.

    BUG-219: throughput-only or out-of-range ratios never become verified acceptable.
    """
    if not isinstance(metrics, dict):
        return {"quality": "unknown", "authority": "none"}
    latency = metrics.get("latency_ms")
    jitter = metrics.get("jitter_ms")
    loss = metrics.get("loss_ratio")
    throughput = metrics.get("throughput_mbps")
    saturation = metrics.get("saturation_ratio")
    out = {"authority": "none", "metrics": {}}
    for key, value, upper in (
        ("latency_ms", latency, None),
        ("jitter_ms", jitter, None),
        ("loss_ratio", loss, 1.0),
        ("throughput_mbps", throughput, None),
        ("saturation_ratio", saturation, 1.0),
    ):
        # AUD-012: reject bools, NaN/Inf, and negatives; ratios must be <= 1.
        if type(value) is bool:
            return {**out, "quality": "unknown", "reason": "invalid_metric_bounds"}
        if type(value) in (int, float) and math.isfinite(value) and value >= 0 and (upper is None or value <= upper):
            out["metrics"][key] = value
        elif type(value) in (int, float):
            return {**out, "quality": "unknown", "reason": "invalid_metric_bounds"}
    # Require at least latency or loss for an acceptability verdict.
    if "latency_ms" not in out["metrics"] and "loss_ratio" not in out["metrics"]:
        return {**out, "quality": "partial" if out["metrics"] else "unknown", "reason": "incomplete_metrics"}
    loss_v = out["metrics"].get("loss_ratio")
    lat = out["metrics"].get("latency_ms")
    jit = out["metrics"].get("jitter_ms")
    sat = out["metrics"].get("saturation_ratio")
    if loss_v is not None and loss_v >= 0.05:
        quality = "degraded_loss"
    elif lat is not None and lat >= 150:
        quality = "degraded_latency"
    elif jit is not None and jit >= 40:
        quality = "degraded_jitter"
    elif sat is not None and sat >= 0.85:
        quality = "saturated"
    else:
        quality = "acceptable"
    return {**out, "quality": quality}


def multiwan_recommend(paths, preferred_id):
    recommendations = []
    preferred = paths.get(preferred_id) or {}
    backup = [p for i, p in paths.items() if i != preferred_id]
    pref_q = (preferred.get("quality") or {}).get("quality")
    if pref_q in ("degraded_loss", "degraded_latency", "degraded_jitter", "saturated"):
        recommendations.append({
            "action": "investigate_preferred_wan",
            "path": preferred_id,
            "reason": pref_q,
            "note": "Do not overwrite Multi-WAN V10; verify probes and existing failover first",
            "automatic": False,
        })
    gaming = preferred.get("quality", {}).get("metrics", {})
    if type(gaming.get("latency_ms")) in (int, float) and gaming["latency_ms"] > 80:
        recommendations.append({
            "action": "prefer_low_latency_mark_for_gaming",
            "reason": "elevated_preferred_latency",
            "evidence": gaming,
            "automatic": False,
        })
    streaming = any((p.get("quality") or {}).get("quality") == "saturated" for p in paths.values())
    if streaming:
        recommendations.append({
            "action": "review_queues_for_streaming",
            "reason": "link_saturation_observed",
            "automatic": False,
        })
    if preferred.get("wan_status") in ("path_unreachable", "partial_connectivity") and any(
        (b.get("wan_status") == "healthy") for b in backup
    ):
        recommendations.append({
            "action": "verify_failover_duration_and_failback",
            "reason": "preferred_down_backup_healthy",
            "automatic": False,
        })
    recommendations.append({
        "action": "retain_existing_multiwan_v10",
        "reason": "policy",
        "note": "Starlink preferred, Teltonika backup; optical WAN not assumed",
        "automatic": False,
    })
    return recommendations


def multiwan_collect(database, enrollment, wan_snapshot_rows, path_metrics=None, now=None):
    # AUD-008: skip only when neither live WAN snapshot nor metrics are available.
    if path_metrics is None and not wan_snapshot_rows:
        return {"status": "unavailable", "reason": "live_collector_not_configured", "authority": "none", "fabricated": False}
    now = time.time() if now is None else now
    specs = multiwan_enrollment(enrollment)
    path_metrics = path_metrics if isinstance(path_metrics, dict) else {}
    health = {row["id"]: row for row in (wan_snapshot_rows or []) if isinstance(row, dict) and "id" in row}
    preferred = next(s["id"] for s in specs.values() if s["role"] == "primary")
    paths = {}
    for ident, spec in specs.items():
        wan = health.get(spec["wan_health_id"], {})
        stamp=wan.get("observed")
        times=wan.get("sample_times",{})
        if type(stamp) not in (int,float) or not -5<=now-stamp<=180 or (wan.get("status") not in ("unknown","intentionally_inactive") and (not isinstance(times,dict) or not times or any(type(t) not in (int,float) or not -5<=now-t<=120 for t in times.values()))):
            wan={"status":"unknown"}
        quality = evaluate_path_quality(path_metrics.get(ident, {}))
        paths[ident] = {
            **spec,
            "wan_status": wan.get("status", "unknown"),
            "source_observed":wan.get("observed"),
            "source_sample_times":wan.get("sample_times",{}),
            "persistent_warning": bool(wan.get("persistent_warning")),
            "reachable_probes": wan.get("reachable_probes"),
            "quality": quality,
            "optical_wan_assumed": False,
        }
    result = {
        "preferred": preferred,
        "paths": paths,
        "recommendations": multiwan_recommend(paths, preferred),
        "authority": "none",
        "automatic_failover": False,
        "overwrites_multiwan_v10": False,
    }
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS multiwan_intelligence (id TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed,result FROM multiwan_intelligence WHERE id='current'").fetchone()
        # REM-007 class: monotonic skip must return durable snapshot, not discarded payload.
        if prior and prior[0] >= now:
            try:
                return json.loads(prior[1])
            except (TypeError, ValueError, json.JSONDecodeError):
                return {"paths": {}, "recommendations": [], "authority": "none", "status": "unavailable"}
        db.execute("INSERT OR REPLACE INTO multiwan_intelligence VALUES (?,?,?)", ("current", now, json.dumps(result)))
    return result


def multiwan_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='multiwan_intelligence'").fetchone():
            return {"paths": {}, "recommendations": [], "authority": "none", "overwrites_multiwan_v10": False}
        row = db.execute("SELECT observed,result FROM multiwan_intelligence WHERE id='current'").fetchone()
    if not row:
        return {"paths": {}, "recommendations": [], "authority": "none", "overwrites_multiwan_v10": False}
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 300:
        value["status"] = "stale"
    for path in value.get("paths",{}).values():
        source=path.get("source_observed")
        times=path.get("source_sample_times",{})
        if value.get("status")=="stale" or type(source) not in (int,float) or not -5<=now-source<=180 or (path.get("wan_status") not in ("unknown","intentionally_inactive") and (not times or any(type(t) not in (int,float) or not -5<=now-t<=120 for t in times.values()))):
            path.update(wan_status="unknown",persistent_warning=False,reachable_probes=None)
            if value.get("status")=="stale":
                path["quality"]={"quality":"unknown","authority":"none"}
    value["recommendations"]=multiwan_recommend(value.get("paths",{}),value.get("preferred"))
    value["authority"] = "none"
    value["automatic_failover"] = False
    value["overwrites_multiwan_v10"] = False
    value["observed"] = stamp
    return value


def multiwan_intelligence_worker():
    import os
    from .wan_health import wan_snapshot
    from .worker_inputs import live_payload_or_skip
    while True:
        try:
            if os.environ.get("INFRAOPS_MULTIWAN_INTEL_ENABLED") == "1":
                wan_rows = wan_snapshot(DB) if os.environ.get("INFRAOPS_WAN_HEALTH_ENABLED") == "1" else []
                metrics = live_payload_or_skip(
                    "INFRAOPS_MULTIWAN_TEST_INJECT",
                    "INFRAOPS_MULTIWAN_PATH_METRICS",
                    "{}",
                )
                if wan_rows or metrics is not None:
                    multiwan_collect(
                        DB,
                        json.loads(os.environ.get("INFRAOPS_MULTIWAN_ENROLLMENT", "[]")),
                        wan_rows,
                        metrics,
                    )
        except Exception as exc:
            log_worker_failure('multi_wan_intelligence', exc)
        time.sleep(60)
