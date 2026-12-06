"""F83: NUC control-plane health from independent host probes (not Grafana/Prometheus alone)."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json, substantive_payload
import json
import re
import sqlite3
import time
from contextlib import closing


def nuc_control_plane_enrollment(entries):
    if not isinstance(entries, list) or len(entries) != 1:
        raise ValueError("NUC enrollment requires exactly one control-plane host")
    entry = entries[0]
    if not isinstance(entry, dict) or set(entry) != {"device", "require_independent_probes"}:
        raise ValueError("Invalid NUC enrollment")
    device, independent = entry["device"], entry["require_independent_probes"]
    if not isinstance(device, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", device):
        raise ValueError("Invalid NUC device")
    if independent is not True:
        raise ValueError("NUC self-health must require independent probes")
    return [dict(entry)]


def project_nuc_health(spec, observation):
    obs = observation if isinstance(observation, dict) else {}
    independent = obs.get("independent_probes") if isinstance(obs.get("independent_probes"), dict) else {}
    monitoring = obs.get("monitoring_stack") if isinstance(obs.get("monitoring_stack"), dict) else {}
    # Fail closed if only self-monitoring is present.
    has_independent = any(
        independent.get(k) is not None for k in ("cpu_percent", "memory_percent", "disk_percent", "load", "systemd_ok")
    )
    result = {
        "device": spec["device"],
        "cpu_percent": independent.get("cpu_percent"),
        "memory_percent": independent.get("memory_percent"),
        "disk_percent": independent.get("disk_percent"),
        "temperature_c": independent.get("temperature_c"),
        "docker_ok": independent.get("docker_ok"),
        "container_stats": independent.get("containers") if isinstance(independent.get("containers"), list) else [],
        "database_bytes": independent.get("database_bytes"),
        "file_descriptors": independent.get("file_descriptors"),
        "worker_health": independent.get("worker_health"),
        "systemd_timers_ok": independent.get("systemd_timers_ok"),
        "signed_deploy_ok": independent.get("signed_deploy_ok"),
        "monitoring_stack": {
            "grafana": monitoring.get("grafana"),
            "prometheus": monitoring.get("prometheus"),
            "used_as_sole_source": False,
        },
        "independent_probes_present": has_independent,
        "authority": "none",
        "automatic_repair": False,
    }
    if not has_independent:
        return {**result, "status": "unknown", "failure_kind": "missing_independent_probes"}
    warnings = []
    for key, limit in (("cpu_percent", 90), ("memory_percent", 90), ("disk_percent", 90)):
        value = result.get(key)
        if type(value) in (int, float) and value >= limit:
            warnings.append(key + "_high")
    if result.get("temperature_c") is not None and result["temperature_c"] >= 85:
        warnings.append("temperature_high")
    if result.get("docker_ok") is False:
        warnings.append("docker_unhealthy")
    if result.get("signed_deploy_ok") is False:
        warnings.append("signed_deploy_problem")
    if result.get("systemd_timers_ok") is False:
        warnings.append("timer_unhealthy")
    result["warnings"] = warnings
    result["status"] = "warning" if warnings else "observed"
    result["readiness"] = {
        "control_plane_degraded": bool(warnings),
        "depends_only_on_grafana_prometheus": False,
        "independent_evidence": True,
    }
    return result


def nuc_control_plane_collect(database, enrollment, observation, now=None):
    now = time.time() if now is None else now
    specs = nuc_control_plane_enrollment(enrollment)
    result = project_nuc_health(specs[0], observation)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS nuc_control_plane_latest (id INTEGER PRIMARY KEY CHECK(id=1), observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed FROM nuc_control_plane_latest WHERE id=1").fetchone()
        if prior and prior[0] >= now:
            return
        db.execute("INSERT OR REPLACE INTO nuc_control_plane_latest VALUES (1,?,?)", (now, json.dumps(result)))


def nuc_control_plane_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='nuc_control_plane_latest'").fetchone():
            return {"control_plane": None, "authority": "none", "depends_only_on_grafana_prometheus": False}
        row = db.execute("SELECT observed,result FROM nuc_control_plane_latest WHERE id=1").fetchone()
    if not row:
        return {"control_plane": None, "authority": "none", "depends_only_on_grafana_prometheus": False}
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 1200:
        value["status"] = "stale"
    value["authority"] = "none"
    return {
        "control_plane": value,
        "observed": stamp,
        "authority": "none",
        "depends_only_on_grafana_prometheus": False,
    }


def nuc_control_plane_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_NUC_CONTROL_PLANE_ENABLED") == "1":
                observation = live_payload_or_skip(
                    "INFRAOPS_NUC_CONTROL_PLANE_TEST_INJECT",
                    "INFRAOPS_NUC_CONTROL_PLANE_OBSERVATION",
                    "{}",
                )
                if substantive_payload(observation):
                    nuc_control_plane_collect(
                        DB,
                        env_json("INFRAOPS_NUC_CONTROL_PLANE_ENROLLMENT", "[]"),
                        observation,
                    )
        except Exception as exc:
            log_worker_failure('nuc_control_plane', exc)
        time.sleep(60)
