"""F123/F124/F127/F128: offline emergency mode, independent watchdog view, management paths, recovery package.

Never grants write authority. Never weakens firewall/auth for convenience. No plaintext credentials in packages.
"""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, substantive_payload
import hashlib
import json
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

OFFLINE_CAPABILITIES = frozenset((
    "local_inventory",
    "read_only_diagnostics",
    "accepted_deterministic_runbooks",
    "local_incident_persistence",
    "local_dashboards",
    "emergency_stop",
))

CLOUD_DEPENDENCIES = frozenset(("openai", "local_ai", "jira", "cloudflare", "internet"))


def offline_emergency_mode(availability, emergency_stop=False, enrolled_runbooks=None):
    """F123: deterministic emergency mode when cloud/AI/Jira/CF/Internet are unavailable."""
    if not isinstance(availability, dict):
        raise ValueError("Invalid availability map")
    for key in CLOUD_DEPENDENCIES:
        value = availability.get(key)
        if value is not True and value is not False and value is not None:
            raise ValueError("Invalid availability flag")
    enrolled_runbooks = enrolled_runbooks if isinstance(enrolled_runbooks, list) else []
    if any(not isinstance(r, str) or not _ID.fullmatch(r) for r in enrolled_runbooks):
        raise ValueError("Invalid enrolled runbooks")
    unavailable = [k for k in CLOUD_DEPENDENCIES if availability.get(k) is not True]
    cloud_ai = availability.get("openai") is True
    local_ai = availability.get("local_ai") is True
    internet = availability.get("internet") is True
    enabled = bool(unavailable) or emergency_stop is True
    allowed = sorted(OFFLINE_CAPABILITIES)
    disabled = []
    if not cloud_ai and not local_ai:
        disabled.append("llm_assisted_diagnosis")
    if availability.get("jira") is not True:
        disabled.append("jira_sync_and_authorization")
    if availability.get("cloudflare") is not True:
        disabled.append("cloudflare_tunnel_verification")
    if not internet:
        disabled.append("external_verification_probes")
        disabled.append("cloud_model_calls")
    return {
        "mode": "offline_emergency" if enabled else "normal",
        "enabled": enabled,
        "unavailable_dependencies": unavailable,
        "allowed_capabilities": allowed,
        "disabled_operations": disabled,
        "accepted_runbooks": list(enrolled_runbooks),
        "emergency_stop": emergency_stop is True,
        "writes_requiring_unavailable_verification": False,
        "authority": "none",
        "automatic_write": False,
    }


def control_plane_watchdog(enrollment, observations):
    """F124: independent watchdog projection outside primary NUC Prometheus."""
    if not isinstance(enrollment, dict) or set(enrollment) != {"watchdog_host", "targets", "allowed_recoveries"}:
        raise ValueError("Invalid watchdog enrollment")
    host, targets, recoveries = enrollment["watchdog_host"], enrollment["targets"], enrollment["allowed_recoveries"]
    if not isinstance(host, str) or not _ID.fullmatch(host):
        raise ValueError("Invalid watchdog_host")
    if not isinstance(targets, list) or not 1 <= len(targets) <= 32:
        raise ValueError("Invalid targets")
    if not isinstance(recoveries, list) or len(recoveries) > 16:
        raise ValueError("Invalid allowed_recoveries")
    if any(not isinstance(t, str) or not _ID.fullmatch(t) for t in targets):
        raise ValueError("Invalid target id")
    if any(not isinstance(r, str) or not _ID.fullmatch(r) for r in recoveries):
        raise ValueError("Invalid recovery id")
    if "mutual_restart_loop" in recoveries:
        raise ValueError("Mutual restart loops are not allowed")
    obs = observations if isinstance(observations, dict) else {}
    findings = []
    for target in targets:
        state = obs.get(target) if isinstance(obs.get(target), dict) else {}
        reachable = state.get("reachable")
        if reachable is False:
            findings.append({"target": target, "status": "unreachable", "depends_on_nuc_prometheus": False})
        elif reachable is True:
            findings.append({"target": target, "status": "reachable", "depends_on_nuc_prometheus": False})
        else:
            findings.append({"target": target, "status": "unknown", "depends_on_nuc_prometheus": False})
    return {
        "watchdog_host": host,
        "findings": findings,
        "allowed_recoveries": list(recoveries),
        "uses_nuc_prometheus_only": False,
        "mutual_restart_loop": False,
        "authority": "none",
        "automatic_write": False,
    }


def management_access_recovery(paths, failing_services=None):
    """F127: track verified emergency management paths; never weaken firewall/auth."""
    if not isinstance(paths, list) or not 1 <= len(paths) <= 64:
        raise ValueError("Invalid management paths")
    failing = failing_services if isinstance(failing_services, list) else []
    if any(not isinstance(s, str) or not _ID.fullmatch(s) for s in failing):
        raise ValueError("Invalid failing service")
    failing_set = set(failing)
    rows = []
    for entry in paths:
        required = {"path_id", "target", "method", "depends_on", "verified"}
        if not isinstance(entry, dict) or not required.issubset(entry):
            raise ValueError("Invalid management path")
        path_id, target, method, depends, verified = (
            entry["path_id"], entry["target"], entry["method"], entry["depends_on"], entry["verified"]
        )
        if any(not isinstance(v, str) or not _ID.fullmatch(v) for v in (path_id, target, method)):
            raise ValueError("Invalid path identity")
        if not isinstance(depends, list) or any(not isinstance(d, str) or not _ID.fullmatch(d) for d in depends):
            raise ValueError("Invalid depends_on")
        if verified is not True and verified is not False:
            raise ValueError("Invalid verified flag")
        blocked_by = [d for d in depends if d in failing_set]
        rows.append({
            "path_id": path_id,
            "target": target,
            "method": method,
            "depends_on": list(depends),
            "verified": verified,
            "blocked_by_failing_service": blocked_by,
            "usable": verified is True and not blocked_by,
            "weaken_firewall": False,
            "weaken_authentication": False,
        })
    return {
        "paths": rows,
        "usable_count": sum(1 for r in rows if r["usable"]),
        "operator_instructions": "Use only verified paths that do not depend on failing services. Do not open firewall holes for convenience.",
        "authority": "none",
        "automatic_write": False,
    }


def build_recovery_package(manifest, include_credentials=False):
    """F128: encrypted/versioned emergency package metadata — credentials excluded."""
    if include_credentials is True:
        raise ValueError("Plaintext credentials must not be included")
    if not isinstance(manifest, dict):
        raise ValueError("Invalid recovery manifest")
    required = {
        "version",
        "inventory_ref",
        "topology_ref",
        "documentation_ref",
        "config_backup_refs",
        "agent_manifest_ref",
        "database_backup_refs",
        "emergency_runbooks",
        "restoration_order",
    }
    if not required.issubset(manifest):
        raise ValueError("Incomplete recovery package manifest")
    version = manifest["version"]
    if not isinstance(version, str) or not re.fullmatch(r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}", version):
        raise ValueError("Invalid package version")
    for key in ("inventory_ref", "topology_ref", "documentation_ref", "agent_manifest_ref"):
        value = manifest[key]
        if not isinstance(value, str) or not 1 <= len(value) <= 256 or "://" in value and "password" in value.lower():
            raise ValueError("Invalid reference")
    for key in ("config_backup_refs", "database_backup_refs", "emergency_runbooks", "restoration_order"):
        value = manifest[key]
        if not isinstance(value, list) or len(value) > 64 or any(not isinstance(x, str) or not 1 <= len(x) <= 128 for x in value):
            raise ValueError("Invalid package list field")
    payload = json.dumps({k: manifest[k] for k in sorted(required)}, sort_keys=True, separators=(",", ":"))
    digest = hashlib.sha256(payload.encode()).hexdigest()
    return {
        "version": version,
        "integrity_sha256": digest,
        "contains_plaintext_credentials": False,
        "offline_accessible": True,
        "restoration_order": list(manifest["restoration_order"]),
        "emergency_runbooks": list(manifest["emergency_runbooks"]),
        "compatibility": "requires_matching_agent_manifest",
        "authority": "none",
        "automatic_write": False,
    }


def offline_independence_collect(database, payload, now=None):
    now = time.time() if now is None else now
    if not isinstance(payload, dict):
        raise ValueError("Invalid offline payload")
    result = {
        "offline": payload.get("offline"),
        "watchdog": payload.get("watchdog"),
        "management": payload.get("management"),
        "package": payload.get("package"),
        "authority": "none",
        "automatic_write": False,
    }
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS offline_independence_latest (scope TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed,result FROM offline_independence_latest WHERE scope=?", ("global",)).fetchone()
        if prior and prior[0] >= now:
            try:
                return json.loads(prior[1])
            except (TypeError, ValueError, json.JSONDecodeError):
                return {"authority": "none", "automatic_write": False, "status": "unavailable"}
        db.execute("INSERT OR REPLACE INTO offline_independence_latest VALUES (?,?,?)", ("global", now, json.dumps(result)))
    return result


def offline_independence_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='offline_independence_latest'").fetchone():
            return {"authority": "none", "automatic_write": False}
        row = db.execute("SELECT observed,result FROM offline_independence_latest WHERE scope=? LIMIT 1", ("global",)).fetchone()
    if not row:
        return {"authority": "none", "automatic_write": False}
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 1800:
        value["status"] = "stale"
    value["authority"] = "none"
    value["automatic_write"] = False
    value["observed"] = stamp
    return value


def offline_independence_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_OFFLINE_INDEPENDENCE_ENABLED") == "1":
                payload = live_payload_or_skip(
                    "INFRAOPS_OFFLINE_INDEPENDENCE_TEST_INJECT",
                    "INFRAOPS_OFFLINE_INDEPENDENCE_PAYLOAD",
                    "{}",
                )
                if substantive_payload(payload):
                    offline_independence_collect(DB, payload)
        except Exception as exc:
            log_worker_failure('offline_independence', exc)
        time.sleep(120)
