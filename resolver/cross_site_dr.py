"""F92: cross-site disaster-recovery planning and isolated tests — no assumed capacity."""
from .worker_diagnostics import log_worker_failure
import json
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
CAPABILITY_KEYS = (
    "encrypted_config_backups",
    "operational_db_backups",
    "recovery_manifests",
    "remote_monitoring",
    "independent_management",
    "emergency_dns",
    "lightweight_control_plane",
)


def cross_site_dr_enrollment(entries):
    if not isinstance(entries, list) or len(entries) != 1:
        raise ValueError("DR enrollment requires exactly one plan")
    entry = entries[0]
    required = {"plan_id", "primary_site", "secondary_site", "capabilities"}
    if not isinstance(entry, dict) or set(entry) != required:
        raise ValueError("Invalid DR plan")
    plan_id, primary, secondary, caps = (
        entry["plan_id"],
        entry["primary_site"],
        entry["secondary_site"],
        entry["capabilities"],
    )
    if not isinstance(plan_id, str) or not _ID.fullmatch(plan_id):
        raise ValueError("Invalid plan_id")
    if {primary, secondary} != {"bernolakovo", "malachov"}:
        raise ValueError("DR sites must be bernolakovo and malachov")
    if not isinstance(caps, dict) or set(caps) - set(CAPABILITY_KEYS):
        raise ValueError("Invalid capabilities map")
    normalized = {}
    for key in CAPABILITY_KEYS:
        value = caps.get(key, False)
        if value is not True and value is not False:
            raise ValueError("Capability flags must be boolean")
        normalized[key] = value
    return [{
        "plan_id": plan_id,
        "primary_site": primary,
        "secondary_site": secondary,
        "capabilities": normalized,
    }]


def evaluate_dr_readiness(plan, capacity_evidence, tests):
    """Plan restoration and isolated tests; never enable failover without verified capacity."""
    if not isinstance(capacity_evidence, dict):
        raise ValueError("Invalid capacity evidence")
    if not isinstance(tests, list) or len(tests) > 32:
        raise ValueError("Invalid DR tests")
    sufficient = capacity_evidence.get("secondary_capacity_sufficient")
    if sufficient is not True and sufficient is not False and sufficient is not None:
        raise ValueError("Invalid secondary_capacity_sufficient")
    # Default: do not assume secondary has enough capacity.
    if sufficient is None:
        sufficient = False
    verified_tests = []
    for test in tests:
        if not isinstance(test, dict) or set(test) != {"name", "isolated", "passed"}:
            raise ValueError("Invalid DR test record")
        name, isolated, passed = test["name"], test["isolated"], test["passed"]
        if not isinstance(name, str) or not _ID.fullmatch(name):
            raise ValueError("Invalid test name")
        if isolated is not True:
            raise ValueError("DR tests must be isolated")
        if passed is not True and passed is not False:
            raise ValueError("Invalid test passed flag")
        verified_tests.append({"name": name, "isolated": True, "passed": passed})
    all_passed = bool(verified_tests) and all(t["passed"] for t in verified_tests)
    present = [k for k, v in plan["capabilities"].items() if v]
    missing = [k for k, v in plan["capabilities"].items() if not v]
    failover_enabled = False  # never auto-enable
    return {
        "plan_id": plan["plan_id"],
        "primary_site": plan["primary_site"],
        "secondary_site": plan["secondary_site"],
        "capabilities_present": present,
        "capabilities_missing": missing,
        "secondary_capacity_sufficient": sufficient,
        "capacity_assumed": False,
        "tests": verified_tests,
        "restoration_planning_only": True,
        "failover_enabled": failover_enabled,
        "ready_for_failover": bool(sufficient and all_passed and not missing),
        "authority": "none",
    }


def cross_site_dr_collect(database, enrollment, capacity_evidence, tests, now=None):
    now = time.time() if now is None else now
    plans = cross_site_dr_enrollment(enrollment)
    result = evaluate_dr_readiness(plans[0], capacity_evidence, tests)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS cross_site_dr_latest (plan_id TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute(
            "SELECT observed FROM cross_site_dr_latest WHERE plan_id=?", (result["plan_id"],)
        ).fetchone()
        if prior and prior[0] >= now:
            return
        db.execute(
            "INSERT OR REPLACE INTO cross_site_dr_latest VALUES (?,?,?)",
            (result["plan_id"], now, json.dumps(result)),
        )


def cross_site_dr_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='cross_site_dr_latest'").fetchone():
            return {"plans": [], "authority": "none", "failover_enabled": False, "capacity_assumed": False}
        rows = db.execute("SELECT plan_id,observed,result FROM cross_site_dr_latest ORDER BY plan_id LIMIT 4").fetchall()
    plans = []
    for plan_id, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 3600:
            value["status"] = "stale"
        value["authority"] = "none"
        value["failover_enabled"] = False
        value["capacity_assumed"] = False
        plans.append({"plan_id": plan_id, "observed": stamp, **value})
    return {"plans": plans, "authority": "none", "failover_enabled": False, "capacity_assumed": False}


def cross_site_dr_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_CROSS_SITE_DR_ENABLED") == "1":
                cross_site_dr_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_CROSS_SITE_DR_ENROLLMENT", "[]")),
                    json.loads(os.environ.get("INFRAOPS_CROSS_SITE_DR_CAPACITY", "{}")),
                    json.loads(os.environ.get("INFRAOPS_CROSS_SITE_DR_TESTS", "[]")),
                )
        except Exception as exc:
            log_worker_failure('cross_site_dr', exc)
        time.sleep(300)
