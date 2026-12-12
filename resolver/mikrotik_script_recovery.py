"""F151: scheduled script / Multi-WAN V10 inspection — never execute AI-generated RouterOS scripts."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json
import json
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def mikrotik_script_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 32:
        raise ValueError("Invalid script enrollment")
    result, seen = [], set()
    for entry in entries:
        required = {"device", "script_id", "expected_enabled", "identity_hash", "reviewed"}
        if not isinstance(entry, dict) or set(entry) != required:
            raise ValueError("Invalid script target")
        device, sid, enabled, digest, reviewed = (
            entry["device"], entry["script_id"], entry["expected_enabled"], entry["identity_hash"], entry["reviewed"]
        )
        if any(not isinstance(v, str) or not _ID.fullmatch(v) for v in (device, sid)):
            raise ValueError("Invalid script identity")
        if not isinstance(digest, str) or not re.fullmatch(r"[a-f0-9]{64}", digest):
            raise ValueError("Invalid identity_hash")
        if enabled is not True and enabled is not False:
            raise ValueError("Invalid expected_enabled")
        if reviewed is not True:
            raise ValueError("Scripts must be explicitly reviewed before enrollment")
        key = (device, sid)
        if key in seen:
            raise ValueError("Duplicate script")
        seen.add(key)
        result.append(dict(entry))
    return result


def evaluate_scripts(enrollment, observations):
    specs = mikrotik_script_enrollment(enrollment)
    if not isinstance(observations, dict):
        raise ValueError("Invalid observations")
    findings = []
    for spec in specs:
        obs = observations.get(spec["script_id"]) if isinstance(observations.get(spec["script_id"]), dict) else {}
        issues = []
        if obs.get("missing_execution") is True:
            issues.append("missing_scheduled_execution")
        if obs.get("disabled") is True and spec["expected_enabled"] is True:
            issues.append("unexpected_script_disablement")
        if type(obs.get("failure_count")) in (int, float) and obs["failure_count"] >= 2:
            issues.append("repeated_script_failures")
        if obs.get("stale_timestamp") is True:
            issues.append("stale_execution_timestamps")
        if obs.get("invalid_runtime") is True:
            issues.append("invalid_runtime_state")
        if isinstance(obs.get("identity_hash"), str) and obs["identity_hash"] != spec["identity_hash"]:
            issues.append("unexpected_configuration_change")
        if not issues:
            continue
        findings.append({
            "device": spec["device"],
            "script_id": spec["script_id"],
            "issues": issues,
            "identity_verified": obs.get("identity_hash") == spec["identity_hash"],
            "reviewed": True,
            "allow_execution": bool(issues) and obs.get("identity_hash") == spec["identity_hash"],
            "ai_generated_script": False,
            "authority": "none",
            "automatic_write": False,
        })
    return {
        "findings": findings,
        "ai_generated_script_execution": False,
        "authority": "none",
    }


def mikrotik_script_collect(database, enrollment, observations, now=None):
    if observations is None:
        return {
            "status": "unavailable",
            "reason": "live_collector_not_configured",
            "authority": "none",
            "fabricated": False,
        }
    now = time.time() if now is None else now
    result = evaluate_scripts(enrollment, observations)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS mikrotik_script_latest (scope TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed,result FROM mikrotik_script_latest WHERE scope=?", ("global",)).fetchone()
        if prior and prior[0] >= now:
            try:
                return json.loads(prior[1])
            except (TypeError, ValueError, json.JSONDecodeError):
                return {"findings": [], "authority": "none", "ai_generated_script_execution": False, "status": "unavailable"}
        db.execute("INSERT OR REPLACE INTO mikrotik_script_latest VALUES (?,?,?)", ("global", now, json.dumps(result)))
    return result


def mikrotik_script_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='mikrotik_script_latest'").fetchone():
            return {"findings": [], "authority": "none", "ai_generated_script_execution": False}
        row = db.execute("SELECT observed,result FROM mikrotik_script_latest WHERE scope=? LIMIT 1", ("global",)).fetchone()
    if not row:
        return {"findings": [], "authority": "none", "ai_generated_script_execution": False}
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 3600:
        value["status"] = "stale"
    value["authority"] = "none"
    value["ai_generated_script_execution"] = False
    value["observed"] = stamp
    return value


def mikrotik_script_recovery_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_MIKROTIK_SCRIPT_ENABLED") == "1":
                mikrotik_script_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_MIKROTIK_SCRIPT_ENROLLMENT", "[]")),
                    live_payload_or_skip("INFRAOPS_MIKROTIK_SCRIPT_TEST_INJECT", "INFRAOPS_MIKROTIK_SCRIPT_OBSERVATIONS", "{}"),
                )
        except Exception as exc:
            log_worker_failure('mikrotik_script_recovery', exc)
        time.sleep(180)
