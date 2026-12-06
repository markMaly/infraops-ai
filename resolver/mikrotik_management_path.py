"""F152: verify management path independence before network modifications."""
import json
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
DEP_KINDS = frozenset(("interface", "bridge", "vlan", "switch", "wan", "routing_table"))


def mikrotik_management_path_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 16:
        raise ValueError("Invalid management path enrollment")
    result, seen = [], set()
    for entry in entries:
        required = {"executor_id", "management_device", "depends_on", "oob_path"}
        if not isinstance(entry, dict) or set(entry) != required:
            raise ValueError("Invalid management path")
        eid, device, deps, oob = entry["executor_id"], entry["management_device"], entry["depends_on"], entry["oob_path"]
        if any(not isinstance(v, str) or not _ID.fullmatch(v) for v in (eid, device)):
            raise ValueError("Invalid management identity")
        if eid in seen:
            raise ValueError("Duplicate executor_id")
        if not isinstance(deps, list) or len(deps) > 32:
            raise ValueError("Invalid depends_on")
        normalized = []
        for dep in deps:
            if not isinstance(dep, dict) or set(dep) != {"kind", "name"}:
                raise ValueError("Invalid dependency")
            if dep["kind"] not in DEP_KINDS or not isinstance(dep["name"], str) or not _ID.fullmatch(dep["name"]):
                raise ValueError("Invalid dependency kind/name")
            normalized.append({"kind": dep["kind"], "name": dep["name"]})
        if oob is not True and oob is not False:
            raise ValueError("Invalid oob_path")
        seen.add(eid)
        result.append({
            "executor_id": eid,
            "management_device": device,
            "depends_on": normalized,
            "oob_path": oob,
        })
    return result


def gate_network_modification(enrollment, proposed_change, path_status=None):
    specs = {e["executor_id"]: e for e in mikrotik_management_path_enrollment(enrollment)}
    if not isinstance(proposed_change, dict) or not {"executor_id", "target_kind", "target_name"}.issubset(proposed_change):
        raise ValueError("Invalid proposed change")
    eid = proposed_change["executor_id"]
    if eid not in specs:
        raise ValueError("Unenrolled executor")
    spec = specs[eid]
    kind, name = proposed_change["target_kind"], proposed_change["target_name"]
    if kind not in DEP_KINDS or not isinstance(name, str) or not _ID.fullmatch(name):
        raise ValueError("Invalid change target")
    path_status = path_status if isinstance(path_status, dict) else {}
    # BUG-212: empty dependency enrollment cannot authorize disruptive changes.
    # Explicit graph_complete/graph_fresh flags are required for risky path claims.
    has_deps = len(spec["depends_on"]) > 0
    graph_complete = path_status.get("graph_complete") is True if "graph_complete" in path_status else has_deps
    graph_fresh = path_status.get("graph_fresh") is True if "graph_fresh" in path_status else has_deps
    affects = any(d["kind"] == kind and d["name"] == name for d in spec["depends_on"])
    oob_ok = spec["oob_path"] is True and path_status.get("oob_available") is True
    # Independent recovery must be an explicit boolean True from verified enrolled path.
    independent_flag = path_status.get("independent_recovery")
    independent = independent_flag is True or oob_ok
    if not has_deps:
        blocked, reason = True, "management_graph_incomplete_or_stale"
    elif "graph_complete" in path_status and path_status.get("graph_complete") is not True:
        blocked, reason = True, "management_graph_incomplete_or_stale"
    elif "graph_fresh" in path_status and path_status.get("graph_fresh") is not True:
        blocked, reason = True, "management_graph_incomplete_or_stale"
    elif independent_flag not in (True, False, None):
        blocked, reason = True, "independent_recovery_unverified"
    elif independent_flag is True and path_status.get("independent_path_verified") is not True and not oob_ok:
        # Asserted independent_recovery without verified enrolled path evidence.
        blocked, reason = True, "independent_recovery_unverified"
    elif affects and not independent:
        blocked, reason = True, "would_disconnect_executor"
    else:
        blocked, reason = False, None
    return {
        "executor_id": eid,
        "management_device": spec["management_device"],
        "change_affects_management_path": affects,
        "oob_path_enrolled": spec["oob_path"],
        "oob_available": path_status.get("oob_available") is True if spec["oob_path"] else None,
        "independent_recovery": independent if independent_flag is True or oob_ok else False,
        "graph_complete": graph_complete,
        "graph_fresh": graph_fresh,
        "allowed": not blocked,
        "reason": reason,
        "authority": "none",
        "automatic_write": False,
    }


def mikrotik_management_path_collect(database, enrollment, proposed_change, path_status=None, now=None):
    now = time.time() if now is None else now
    result = gate_network_modification(enrollment, proposed_change, path_status)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS mikrotik_management_path_latest (executor_id TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute(
            "SELECT observed FROM mikrotik_management_path_latest WHERE executor_id=?", (result["executor_id"],)
        ).fetchone()
        if prior and prior[0] >= now:
            return result
        db.execute(
            "INSERT OR REPLACE INTO mikrotik_management_path_latest VALUES (?,?,?)",
            (result["executor_id"], now, json.dumps(result)),
        )
    return result


def mikrotik_management_path_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='mikrotik_management_path_latest'").fetchone():
            return {"executors": [], "authority": "none"}
        rows = db.execute(
            "SELECT executor_id,observed,result FROM mikrotik_management_path_latest ORDER BY executor_id LIMIT 16"
        ).fetchall()
    executors = []
    for eid, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 1800:
            value["status"] = "stale"
        value["authority"] = "none"
        executors.append({"executor_id": eid, "observed": stamp, **value})
    return {"executors": executors, "authority": "none"}


def mikrotik_management_path_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_MIKROTIK_MGMT_PATH_ENABLED") == "1":
                change = json.loads(os.environ.get("INFRAOPS_MIKROTIK_MGMT_PATH_CHANGE", "{}"))
                if change:
                    mikrotik_management_path_collect(
                        DB,
                        json.loads(os.environ.get("INFRAOPS_MIKROTIK_MGMT_PATH_ENROLLMENT", "[]")),
                        change,
                        json.loads(os.environ.get("INFRAOPS_MIKROTIK_MGMT_PATH_STATUS", "{}")),
                    )
        except Exception as exc:
            print("MikroTik management path:", type(exc).__name__, flush=True)
        time.sleep(60)
