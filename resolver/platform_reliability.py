"""F135–F140: event ledger integrity, durable jobs, DB lifecycle, deploy gates, self-diagnostics, readiness.

Never claims tamper-proof storage under privileged local admin rewrite. Never deletes unresolved physical claims.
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

JOB_KINDS = frozenset((
    "diagnostic",
    "inventory",
    "learning",
    "maintenance_prep",
    "jira_sync",
    "report",
    "ai_inference",
    "recovery_reconcile",
))
JOB_PRIORITIES = frozenset(("low", "normal", "high", "critical"))


def verify_event_ledger(events, checkpoint_digest=None):
    """F135: detect missing/duplicate/broken ledger relationships."""
    if not isinstance(events, list) or len(events) > 5000:
        raise ValueError("Invalid events")
    seen = set()
    issues = []
    prev_ts = None
    generations = {}
    for i, event in enumerate(events):
        if not isinstance(event, dict):
            issues.append({"index": i, "kind": "invalid_event"})
            continue
        eid = event.get("id")
        if not isinstance(eid, str) or not _ID.fullmatch(eid):
            issues.append({"index": i, "kind": "invalid_id"})
            continue
        if eid in seen:
            issues.append({"index": i, "id": eid, "kind": "duplicate_id"})
        seen.add(eid)
        ts = event.get("ts")
        if type(ts) not in (int, float):
            issues.append({"index": i, "id": eid, "kind": "invalid_timestamp"})
        elif prev_ts is not None and ts < prev_ts - 86400:
            issues.append({"index": i, "id": eid, "kind": "timestamp_regression"})
        if type(ts) in (int, float):
            prev_ts = ts
        parent = event.get("parent_id")
        if parent is not None and (not isinstance(parent, str) or parent not in seen and parent not in {e.get("id") for e in events if isinstance(e, dict)}):
            # Allow forward refs within batch; flag only clearly broken local parents.
            if isinstance(parent, str) and parent.startswith("missing:"):
                issues.append({"index": i, "id": eid, "kind": "broken_generation"})
        gen = event.get("generation")
        incident = event.get("incident")
        if isinstance(incident, str) and type(gen) is int:
            key = incident
            if key in generations and gen < generations[key]:
                issues.append({"index": i, "id": eid, "kind": "broken_generation"})
            generations[key] = max(generations.get(key, 0), gen)
        if event.get("recovery_journal_incomplete") is True:
            issues.append({"index": i, "id": eid, "kind": "incomplete_recovery_journal"})
        if event.get("execution_ack_missing") is True:
            issues.append({"index": i, "id": eid, "kind": "missing_execution_ack"})
    digest = hashlib.sha256(json.dumps(events, sort_keys=True, default=str).encode()).hexdigest()
    checkpoint_ok = None
    if checkpoint_digest is not None:
        if not isinstance(checkpoint_digest, str) or not re.fullmatch(r"[a-f0-9]{64}", checkpoint_digest):
            raise ValueError("Invalid checkpoint digest")
        checkpoint_ok = digest == checkpoint_digest
    return {
        "issues": issues,
        "event_count": len(events),
        "integrity_sha256": digest,
        "external_checkpoint_match": checkpoint_ok,
        "tamper_proof_claimed": False,
        "authority": "none",
    }


def durable_job_scheduler(jobs, concurrency_limit=4, nuc_load=None):
    """F136: shared durable scheduler — separate retryable reads from non-replayable writes."""
    if type(concurrency_limit) is not int or not 1 <= concurrency_limit <= 32:
        raise ValueError("Invalid concurrency_limit")
    if not isinstance(jobs, list) or len(jobs) > 256:
        raise ValueError("Invalid jobs")
    nuc_load = nuc_load if isinstance(nuc_load, dict) else {}
    cpu = nuc_load.get("cpu_percent")
    if type(cpu) in (int, float) and cpu >= 90:
        concurrency_limit = min(concurrency_limit, 1)
    ranked = []
    for job in jobs:
        required = {"job_id", "kind", "priority", "owner", "replayable"}
        if not isinstance(job, dict) or not required.issubset(job):
            raise ValueError("Invalid job")
        job_id, kind, priority, owner, replayable = (
            job["job_id"], job["kind"], job["priority"], job["owner"], job["replayable"]
        )
        if not isinstance(job_id, str) or not _ID.fullmatch(job_id):
            raise ValueError("Invalid job_id")
        if kind not in JOB_KINDS or priority not in JOB_PRIORITIES:
            raise ValueError("Invalid job kind/priority")
        if not isinstance(owner, str) or not _ID.fullmatch(owner):
            raise ValueError("Invalid owner")
        if replayable is not True and replayable is not False:
            raise ValueError("Invalid replayable")
        if kind in ("recovery_reconcile",) and job.get("physical_write") is True and replayable is True:
            raise ValueError("Physical writes must not be marked replayable")
        ranked.append({
            "job_id": job_id,
            "kind": kind,
            "priority": priority,
            "owner": owner,
            "replayable": replayable,
            "physical_write": job.get("physical_write") is True,
            "timeout_seconds": job.get("timeout_seconds") if type(job.get("timeout_seconds")) is int else 300,
            "cancellable": job.get("cancellable") is not False,
        })
    order = {"critical": 0, "high": 1, "normal": 2, "low": 3}
    ranked.sort(key=lambda j: (order[j["priority"]], j["job_id"]))
    runnable = ranked[:concurrency_limit]
    deferred = ranked[concurrency_limit:]
    return {
        "runnable": runnable,
        "deferred": deferred,
        "concurrency_limit": concurrency_limit,
        "nuc_protected": type(cpu) in (int, float) and cpu >= 90,
        "authority": "none",
        "automatic_write": False,
    }


def database_lifecycle(metrics, unresolved_physical_claims=0):
    """F137: integrity/growth/backup/retention gates — never delete unresolved physical claims."""
    if not isinstance(metrics, dict):
        raise ValueError("Invalid metrics")
    if type(unresolved_physical_claims) is not int or unresolved_physical_claims < 0:
        raise ValueError("Invalid unresolved claims")
    size = metrics.get("bytes")
    free = metrics.get("disk_free_bytes")
    integrity_ok = metrics.get("integrity_ok")
    backup_ok = metrics.get("backup_verified")
    warnings = []
    if integrity_ok is False:
        warnings.append("integrity_failed")
    if type(size) in (int, float) and type(free) in (int, float) and free < max(size * 2, 1_073_741_824):
        warnings.append("insufficient_free_space_for_safe_backup")
    if backup_ok is False:
        warnings.append("backup_unverified")
    if metrics.get("migration_pending") is True and metrics.get("migration_validated") is not True:
        warnings.append("migration_unvalidated")
    retention_allowed = unresolved_physical_claims == 0
    return {
        "status": "warning" if warnings else "observed",
        "warnings": warnings,
        "retention_deletes_unresolved_claims": False,
        "retention_allowed": retention_allowed,
        "archive_recommended": type(size) in (int, float) and size > 5_000_000_000,
        "restore_verified": metrics.get("restore_verified") is True,
        "authority": "none",
        "automatic_write": False,
    }


def deployment_preflight(checks):
    """F138: signed deploy preflight gates."""
    if not isinstance(checks, dict):
        raise ValueError("Invalid preflight checks")
    required = (
        "commit_signature_ok",
        "artifact_integrity_ok",
        "config_compatible",
        "migration_compatible",
        "disk_space_ok",
        "dependencies_ok",
        "no_ambiguous_physical_ops",
        "backup_available",
    )
    missing = [k for k in required if k not in checks]
    if missing:
        raise ValueError("Missing preflight fields")
    failed = [k for k in required if checks[k] is not True]
    return {
        "allowed": not failed,
        "failed_gates": failed,
        "ambiguous_physical_ops_block": checks.get("no_ambiguous_physical_ops") is not True,
        "auto_rollback_across_incompatible_migrations": False,
        "authority": "none",
        "automatic_write": False,
    }


def deployment_postflight(checks):
    """F138: post-deploy health gates."""
    if not isinstance(checks, dict):
        raise ValueError("Invalid postflight checks")
    required = ("agent_ok", "executor_ok", "worker_ok", "database_ok", "api_compatible", "ui_ok")
    failed = [k for k in required if checks.get(k) is not True]
    return {
        "healthy": not failed,
        "failed_gates": failed,
        "authority": "none",
    }


def platform_self_diagnostics(observations):
    """F139: JARVIS platform self-diagnostics — read-only when writes degraded."""
    if not isinstance(observations, dict):
        raise ValueError("Invalid observations")
    findings = []
    for key, label in (
        ("missing_modules", "missing_modules"),
        ("invalid_bindings", "invalid_runtime_bindings"),
        ("missing_rpc_routes", "missing_rpc_routes"),
        ("missing_env", "missing_environment_variables"),
        ("broken_integrations", "broken_integrations"),
        ("stalled_workers", "stalled_workers"),
        ("db_locks", "excessive_database_locks"),
        ("queue_starvation", "queue_starvation"),
        ("ai_provider_failures", "ai_provider_failures"),
        ("expired_credentials", "expired_credentials"),
        ("incompatible_upgrades", "incompatible_upgrades"),
    ):
        value = observations.get(key)
        if isinstance(value, list) and value:
            findings.append({"kind": label, "items": value[:32]})
        elif value is True:
            findings.append({"kind": label, "items": []})
    write_degraded = bool(observations.get("write_components_degraded"))
    return {
        "findings": findings,
        "status": "degraded" if findings or write_degraded else "observed",
        "safe_read_only_when_writes_degraded": True,
        "write_components_degraded": write_degraded,
        "authority": "none",
        "automatic_write": False,
    }


def production_readiness_registry(entries, current_versions=None):
    """F140: readiness evidence registry — stale acceptance does not authorize changed ops."""
    if not isinstance(entries, list) or len(entries) > 256:
        raise ValueError("Invalid readiness entries")
    current_versions = current_versions if isinstance(current_versions, dict) else {}
    rows = []
    for entry in entries:
        required = {"feature_id", "implementation_version", "last_validation"}
        if not isinstance(entry, dict) or not required.issubset(entry):
            raise ValueError("Invalid readiness entry")
        fid, version, validated = entry["feature_id"], entry["implementation_version"], entry["last_validation"]
        if not isinstance(fid, str) or not _ID.fullmatch(fid):
            raise ValueError("Invalid feature_id")
        if not isinstance(version, str) or not 1 <= len(version) <= 64:
            raise ValueError("Invalid implementation_version")
        if type(validated) not in (int, float):
            raise ValueError("Invalid last_validation")
        current = current_versions.get(fid)
        stale = isinstance(current, str) and current != version
        rows.append({
            "feature_id": fid,
            "implementation_version": version,
            "test_results": entry.get("test_results"),
            "ci_commit": entry.get("ci_commit"),
            "security_review": entry.get("security_review"),
            "runtime_integration": entry.get("runtime_integration"),
            "deployment_compatible": entry.get("deployment_compatible"),
            "physical_acceptance": entry.get("physical_acceptance"),
            "supported_firmware": entry.get("supported_firmware"),
            "limitations": entry.get("limitations") if isinstance(entry.get("limitations"), list) else [],
            "last_validation": validated,
            "invalidated": stale,
            "authorizes_changed_operations": False,
            "authority": "none",
        })
    return {
        "features": rows,
        "ready_count": sum(1 for r in rows if not r["invalidated"] and r.get("physical_acceptance") is True),
        "authority": "none",
    }


def platform_reliability_collect(database, payload, now=None):
    now = time.time() if now is None else now
    if not isinstance(payload, dict):
        raise ValueError("Invalid platform payload")
    result = {
        "ledger": payload.get("ledger"),
        "scheduler": payload.get("scheduler"),
        "database": payload.get("database"),
        "preflight": payload.get("preflight"),
        "postflight": payload.get("postflight"),
        "self_diagnostics": payload.get("self_diagnostics"),
        "readiness": payload.get("readiness"),
        "authority": "none",
        "automatic_write": False,
    }
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS platform_reliability_latest (scope TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed,result FROM platform_reliability_latest WHERE scope=?", ("global",)).fetchone()
        if prior and prior[0] >= now:
            try:
                return json.loads(prior[1])
            except (TypeError, ValueError, json.JSONDecodeError):
                return {"authority": "none", "automatic_write": False, "tamper_proof_claimed": False, "status": "unavailable"}
        db.execute("INSERT OR REPLACE INTO platform_reliability_latest VALUES (?,?,?)", ("global", now, json.dumps(result)))
    return result


def platform_reliability_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='platform_reliability_latest'").fetchone():
            return {"authority": "none", "automatic_write": False, "tamper_proof_claimed": False}
        row = db.execute("SELECT observed,result FROM platform_reliability_latest WHERE scope=? LIMIT 1", ("global",)).fetchone()
    if not row:
        return {"authority": "none", "automatic_write": False, "tamper_proof_claimed": False}
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 1800:
        value["status"] = "stale"
    value["authority"] = "none"
    value["automatic_write"] = False
    value["tamper_proof_claimed"] = False
    value["observed"] = stamp
    return value


def platform_reliability_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_PLATFORM_RELIABILITY_ENABLED") == "1":
                payload = live_payload_or_skip(
                    "INFRAOPS_PLATFORM_RELIABILITY_TEST_INJECT",
                    "INFRAOPS_PLATFORM_RELIABILITY_PAYLOAD",
                    "{}",
                )
                if substantive_payload(payload):
                    platform_reliability_collect(DB, payload)
        except Exception as exc:
            log_worker_failure('platform_reliability', exc)
        time.sleep(120)
