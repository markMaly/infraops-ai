"""F90: Bernolákovo ↔ Malachov connectivity intelligence from independent observations."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json
import json
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def cross_site_enrollment(entries):
    if not isinstance(entries, list) or len(entries) != 1:
        raise ValueError("Cross-site enrollment requires exactly one path")
    entry = entries[0]
    required = {"path_id", "local_site", "remote_site", "probes"}
    if not isinstance(entry, dict) or set(entry) != required:
        raise ValueError("Invalid cross-site path")
    path_id, local, remote, probes = entry["path_id"], entry["local_site"], entry["remote_site"], entry["probes"]
    if not isinstance(path_id, str) or not _ID.fullmatch(path_id):
        raise ValueError("Invalid path_id")
    if {local, remote} != {"bernolakovo", "malachov"}:
        raise ValueError("Path must connect bernolakovo and malachov")
    allowed = frozenset(("reachability", "latency", "loss", "routing", "vpn", "dns", "management"))
    if not isinstance(probes, list) or not probes or len(probes) > 16 or any(p not in allowed for p in probes):
        raise ValueError("Invalid probes")
    return [{"path_id": path_id, "local_site": local, "remote_site": remote, "probes": list(probes)}]


def classify_cross_site(path, local_obs, remote_obs):
    local = local_obs if isinstance(local_obs, dict) else {}
    remote = remote_obs if isinstance(remote_obs, dict) else {}
    metrics = {
        "reachability": local.get("reachability"),
        "latency_ms": local.get("latency_ms") if type(local.get("latency_ms")) in (int, float) else None,
        "packet_loss": local.get("packet_loss") if type(local.get("packet_loss")) in (int, float) else None,
        "routing_ok": local.get("routing_ok"),
        "vpn_ok": local.get("vpn_ok"),
        "dns_ok": local.get("dns_ok"),
        "management_ok": local.get("management_ok"),
        "remote_internet_ok": remote.get("internet_ok"),
        "local_internet_ok": local.get("internet_ok"),
        "remote_agent_ok": remote.get("agent_ok"),
        "remote_router_ok": remote.get("router_ok"),
    }
    failure = None
    if metrics["local_internet_ok"] is False and metrics["remote_internet_ok"] is not False:
        failure = "local_internet_failure"
    elif metrics["remote_internet_ok"] is False and metrics["local_internet_ok"] is True:
        failure = "remote_internet_failure"
    elif metrics["vpn_ok"] is False and metrics["reachability"] is False:
        failure = "tunnel_failure"
    elif metrics["remote_router_ok"] is False:
        failure = "remote_router_failure"
    elif metrics["remote_agent_ok"] is False and metrics["reachability"] is True:
        failure = "remote_agent_failure"
    elif metrics["reachability"] is False:
        failure = "path_unreachable"
    return {
        "path_id": path["path_id"],
        "local_site": path["local_site"],
        "remote_site": path["remote_site"],
        "metrics": metrics,
        "failure_kind": failure,
        "independent_observations": True,
        "status": "degraded" if failure else ("observed" if metrics["reachability"] is True else "unknown"),
        "authority": "none",
    }


def cross_site_collect(database, enrollment, local_obs, remote_obs, now=None):
    now = time.time() if now is None else now
    specs = cross_site_enrollment(enrollment)
    if not isinstance(local_obs, dict) or not isinstance(remote_obs, dict):
        raise ValueError("Invalid cross-site observations")
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS cross_site_connectivity_latest (path_id TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        for spec in specs:
            prior = db.execute(
                "SELECT observed FROM cross_site_connectivity_latest WHERE path_id=?", (spec["path_id"],)
            ).fetchone()
            if prior and prior[0] >= now:
                continue
            result = classify_cross_site(spec, local_obs, remote_obs)
            db.execute(
                "INSERT OR REPLACE INTO cross_site_connectivity_latest VALUES (?,?,?)",
                (spec["path_id"], now, json.dumps(result)),
            )


def cross_site_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='cross_site_connectivity_latest'"
        ).fetchone():
            return {"paths": [], "authority": "none"}
        rows = db.execute(
            "SELECT path_id,observed,result FROM cross_site_connectivity_latest ORDER BY path_id LIMIT 4"
        ).fetchall()
    paths = []
    for path_id, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 1200:
            value["status"] = "stale"
        value["authority"] = "none"
        paths.append({"path_id": path_id, "observed": stamp, **value})
    return {"paths": paths, "authority": "none"}


def cross_site_connectivity_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_CROSS_SITE_ENABLED") == "1":
                local_obs = live_payload_or_skip(
                    "INFRAOPS_CROSS_SITE_TEST_INJECT",
                    "INFRAOPS_CROSS_SITE_LOCAL_OBS",
                    "{}",
                )
                remote_obs = live_payload_or_skip(
                    "INFRAOPS_CROSS_SITE_TEST_INJECT",
                    "INFRAOPS_CROSS_SITE_REMOTE_OBS",
                    "{}",
                )
                if local_obs is not None and remote_obs is not None:
                    cross_site_collect(
                        DB,
                        env_json("INFRAOPS_CROSS_SITE_ENROLLMENT", "[]"),
                        local_obs,
                        remote_obs,
                    )
        except Exception as exc:
            log_worker_failure('cross_site_connectivity', exc)
        time.sleep(120)
