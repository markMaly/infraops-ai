"""F92: cross-site disaster-recovery planning and isolated tests — no assumed capacity."""
from .worker_diagnostics import log_worker_failure
import json
import math
from .worker_inputs import live_payload_or_skip, env_json, env_flag
from .remote_site_agent import remote_report_current, remote_site_agent_enrollment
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


def evaluate_dr_readiness(plan, capacity_evidence, tests, now=None, *, artifact_verifier=None):
    now = time.time() if now is None else now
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
    stamp = capacity_evidence.get("observed")
    if type(now) not in (int, float) or not math.isfinite(now) or now < 0:
        raise ValueError("Invalid DR clock")
    capacity_fresh = type(stamp) in (int, float) and math.isfinite(stamp) and 0 <= stamp and -5 <= now - stamp <= 900
    sufficient = sufficient is True and capacity_fresh and capacity_evidence.get("site_id") == plan["secondary_site"]
    verified_tests = []
    seen = set()
    for test in tests:
        if not isinstance(test, dict) or not {"name", "isolated", "passed"} <= set(test) or set(test) - {"name", "isolated", "passed", "observed", "site_id", "artifact_id", "sha256", "run_id"}:
            raise ValueError("Invalid DR test record")
        name, isolated, passed = test["name"], test["isolated"], test["passed"]
        if not isinstance(name, str) or not _ID.fullmatch(name):
            raise ValueError("Invalid test name")
        if isolated is not True:
            raise ValueError("DR tests must be isolated")
        if passed is not True and passed is not False:
            raise ValueError("Invalid test passed flag")
        if name in seen:
            raise ValueError("Duplicate DR test")
        seen.add(name)
        stamp = test.get("observed")
        fresh = type(stamp) in (int, float) and math.isfinite(stamp) and 0 <= stamp and -5 <= now - stamp <= 30 * 86400
        artifact_ok = all(isinstance(test.get(k),str) and _ID.fullmatch(test[k]) for k in ("artifact_id","run_id")) and isinstance(test.get("sha256"),str) and re.fullmatch(r"[a-f0-9]{64}",test["sha256"]) is not None
        # Never invoke a verifier for stale, failed or wrong-site evidence.
        independent = False
        if artifact_ok and fresh and passed is True and test.get("site_id") == plan["secondary_site"] and callable(artifact_verifier):
            try:
                independent = artifact_verifier(plan,test) is True
            except Exception:
                # Unavailable verification is not a successful DR rehearsal.
                independent = False
        verified_tests.append({"name": name, "isolated": True, "passed": passed, "observed": stamp, "verified": bool(fresh and test.get("site_id") == plan["secondary_site"] and independent), "artifact_id":test.get("artifact_id"), "sha256":test.get("sha256"), "run_id":test.get("run_id")})
    required_tests = {"config_restore", "database_restore", "manifest_restore", "remote_monitoring", "management_path", "dns_recovery", "control_plane_restore"}
    all_passed = required_tests <= seen and all(t["passed"] and t["verified"] for t in verified_tests)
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
        "capacity_observed": capacity_evidence.get("observed"),
        "missing_tests": sorted(required_tests - seen),
        "restoration_planning_only": True,
        "failover_enabled": failover_enabled,
        "ready_for_failover": bool(sufficient and all_passed and not missing),
        "authority": "none",
    }


def cross_site_dr_collect(database, enrollment, capacity_evidence, tests, now=None, *, artifact_verifier=None):
    now = time.time() if now is None else now
    plans = cross_site_dr_enrollment(enrollment)
    if capacity_evidence is None or tests is None:
        result = {"plan_id": plans[0]["plan_id"], "primary_site": plans[0]["primary_site"], "secondary_site": plans[0]["secondary_site"], "status": "unavailable", "ready_for_failover": False, "authority": "none", "failover_enabled": False}
    else:
        result = evaluate_dr_readiness(plans[0], capacity_evidence, tests, now, artifact_verifier=artifact_verifier)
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
        capacity_stamp = value.get("capacity_observed")
        if not -5 <= now - stamp <= 900 or type(capacity_stamp) not in (int, float) or not -5 <= now - capacity_stamp <= 900 or any(type(t.get("observed")) not in (int, float) or not -5 <= now - t["observed"] <= 30 * 86400 for t in value.get("tests", [])):
            if value.get("status") != "unavailable":
                value["status"] = "stale"
            value["ready_for_failover"] = False
        value["authority"] = "none"
        value["failover_enabled"] = False
        value["capacity_assumed"] = False
        plans.append({"plan_id": plan_id, "observed": stamp, **value})
    return {"plans": plans, "authority": "none", "failover_enabled": False, "capacity_assumed": False}


def cross_site_dr_live_evidence(database, enrollment, agent_id, now=None, *, remote_enrollment=None, remote_keys=None):
    """Read only current authenticated observations from the explicitly pinned agent."""
    now = time.time() if now is None else now
    plan = cross_site_dr_enrollment(enrollment)[0]
    if not isinstance(agent_id,str) or not _ID.fullmatch(agent_id):
        return None,None
    if remote_enrollment is None or remote_keys is None:
        return None,None
    if not any(a["agent_id"] == agent_id and a["site_id"] == plan["secondary_site"] for a in remote_site_agent_enrollment(remote_enrollment)):
        return None,None
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='remote_site_agent_latest'").fetchone():
            return None,None
        row = db.execute("SELECT observed,result FROM remote_site_agent_latest WHERE agent_id=?", (agent_id,)).fetchone()
    if not row or not -5 <= now-row[0] <= 300:
        return None,None
    report = json.loads(row[1])
    if not remote_report_current(report,agent_id,remote_enrollment,remote_keys):
        return None,None
    if report.get("authenticated_transport") is not True or report.get("site_id") != plan["secondary_site"] or report.get("connectivity_up") is not True:
        return None,None
    capacity, tests = None, None
    for event in report.get("buffered", []):
        source=event.get("source_observed")
        if event.get("kind") != "diagnostic" or event.get("held_during_outage") is not False or event.get("live_evidence") is not True or type(source) not in (int,float) or not -5<=now-source<=300:
            continue
        payload = event.get("payload", {})
        if payload.get("type") != "dr_readiness" or payload.get("plan_id") != plan["plan_id"]:
            continue
        if capacity is not None:
            return None,None
        capacity, tests = payload.get("capacity"), payload.get("tests")
        if not isinstance(capacity,dict) or not isinstance(tests,list):
            return None,None
        if capacity.get("site_id") != plan["secondary_site"]:
            return None,None
        stamp = capacity.get("observed")
        if type(stamp) not in (int,float) or not -5 <= row[0]-stamp <= 900 or not -5 <= now-stamp <= 900:
            return None,None
    return capacity,tests


def load_artifact_verifier(path=None):
    """Optional local attestation verifier. Missing or invalid config yields None."""
    import os
    from pathlib import Path
    raw = path if path is not None else os.environ.get("INFRAOPS_CROSS_SITE_DR_ATTESTATION_DIR", "")
    if not isinstance(raw, str) or not raw:
        return None
    root = Path(raw)
    if not root.is_absolute() or root.resolve() != root or not root.is_dir():
        return None

    def verify(plan, test):
        try:
            artifact_id = test.get("artifact_id")
            digest = test.get("sha256")
            if not isinstance(artifact_id, str) or not _ID.fullmatch(artifact_id):
                return False
            if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
                return False
            marker = root / (artifact_id + ".sha256")
            if marker.resolve().parent != root or not marker.is_file():
                return False
            recorded = marker.read_text(encoding="utf-8").strip().lower()
            if recorded != digest:
                return False
            if test.get("site_id") != plan.get("secondary_site"):
                return False
            return True
        except Exception:
            return False

    return verify


def cross_site_dr_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_CROSS_SITE_DR_ENABLED") == "1":
                enrollment = json.loads(os.environ.get("INFRAOPS_CROSS_SITE_DR_ENROLLMENT", "[]"))
                capacity = live_payload_or_skip("INFRAOPS_CROSS_SITE_DR_TEST_INJECT", "INFRAOPS_CROSS_SITE_DR_CAPACITY", "{}")
                tests = live_payload_or_skip("INFRAOPS_CROSS_SITE_DR_TEST_INJECT", "INFRAOPS_CROSS_SITE_DR_TESTS", "[]")
                if capacity is None and tests is None:
                    from .worker_inputs import env_json, env_flag
                    if env_flag("INFRAOPS_REMOTE_SITE_AGENT_ENABLED"):
                        capacity, tests = cross_site_dr_live_evidence(DB, enrollment, os.environ.get("INFRAOPS_CROSS_SITE_DR_AGENT_ID"), remote_enrollment=env_json("INFRAOPS_REMOTE_SITE_AGENT_ENROLLMENT","[]"), remote_keys=json.loads(os.environ.get("INFRAOPS_REMOTE_SITE_AGENT_KEYS","{}")))
                verifier = load_artifact_verifier()
                cross_site_dr_collect(DB, enrollment, capacity, tests, artifact_verifier=verifier)
        except Exception as exc:
            log_worker_failure('cross_site_dr', exc)
        time.sleep(300)
