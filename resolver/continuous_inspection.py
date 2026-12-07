"""F141: continuous proactive inspection of enrolled infrastructure — not alert-driven only."""
from .worker_inputs import live_payload_or_skip
from .worker_diagnostics import log_worker_failure
import hashlib
import json
import math
import re
import sqlite3
import time
import uuid
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
CHECK_KINDS = frozenset((
    "device_availability",
    "service_availability",
    "network_link",
    "dns_resolution",
    "wan_connectivity",
    "wireless_availability",
    "storage",
    "certificate",
    "resource_utilization",
    "management_connectivity",
    "integration_health",
    "configuration_drift",
))
CRITICALITY = frozenset(("critical", "high", "normal", "low"))
_OBSERVATION_TTL = 900
KNOWN_SITES = frozenset(("bernolakovo", "malachov", "shared"))


def continuous_inspection_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 128:
        raise ValueError("Invalid continuous inspection enrollment")
    result, seen = [], set()
    for entry in entries:
        required = {"target", "checks", "criticality", "interval_seconds", "site"}
        if not isinstance(entry, dict) or not required.issubset(entry) or set(entry) - required - {"max_poll_per_hour"}:
            raise ValueError("Invalid inspection target")
        target, checks, crit, interval = entry["target"], entry["checks"], entry["criticality"], entry["interval_seconds"]
        site = entry["site"]
        if site not in KNOWN_SITES:
            raise ValueError("Invalid site")
        if not isinstance(target, str) or not _ID.fullmatch(target):
            raise ValueError("Invalid target")
        key = (site, target)
        if key in seen:
            raise ValueError("Duplicate site/target")
        if not isinstance(checks, list) or not checks or len(checks) > 16 or any(c not in CHECK_KINDS for c in checks) or len(set(checks)) != len(checks):
            raise ValueError("Invalid checks")
        if crit not in CRITICALITY:
            raise ValueError("Invalid criticality")
        if type(interval) is not int or not 30 <= interval <= 86400:
            raise ValueError("Invalid interval_seconds")
        # AUD-013: use ceiling so non-divisor intervals cannot exceed the hourly budget.
        default_poll = max(1, math.ceil(3600 / interval))
        max_poll = entry.get("max_poll_per_hour", default_poll)
        if type(max_poll) is not int or not 1 <= max_poll <= 120:
            raise ValueError("Invalid max_poll_per_hour")
        if math.ceil(3600 / interval) > max_poll:
            raise ValueError("Interval would exceed max_poll_per_hour")
        seen.add(key)
        result.append({
            "target": target,
            "site": site,
            "checks": list(checks),
            "criticality": crit,
            "interval_seconds": interval,
            "max_poll_per_hour": max_poll,
        })
    return result


def _finite_stamp(value):
    return type(value) in (int, float) and math.isfinite(value)


def evaluate_inspection(spec, observation, now=None, last_polled=None):
    """Evaluate one target. Preserves source observation timestamps (BUG-214)."""
    now = time.time() if now is None else now
    obs = observation if isinstance(observation, dict) else {}
    if last_polled is not None and _finite_stamp(last_polled) and now - last_polled < spec["interval_seconds"]:
        return {
            "target": spec["target"],
            "site": spec.get("site", "default"),
            "skipped": True,
            "reason": "interval_not_elapsed",
            "incident_created": False,
            "incident_candidate": False,
            "incident_committed": False,
            "authority": "none",
            "processed_at": now,
        }
    findings = []
    for check in spec["checks"]:
        sample = obs.get(check)
        if not isinstance(sample, dict):
            findings.append({"check": check, "status": "unknown", "evidence": False, "observation_time": None, "fresh": False})
            continue
        stamp = sample.get("observed")
        fresh = _finite_stamp(stamp) and -5 <= now - stamp <= _OBSERVATION_TTL
        status = sample.get("status") if isinstance(sample.get("status"), str) else "unknown"
        evidence = sample.get("evidence") is True and fresh
        findings.append({
            "check": check,
            "status": status if fresh else "stale",
            "evidence": evidence,
            "observation_time": stamp if _finite_stamp(stamp) else None,
            "received_at": sample.get("received_at") if _finite_stamp(sample.get("received_at")) else None,
            "fresh": fresh,
        })
    actionable = [f for f in findings if f["evidence"] and f["status"] in ("unhealthy", "down", "degraded", "drift", "unavailable")]
    return {
        "target": spec["target"],
        "site": spec.get("site", "default"),
        "criticality": spec["criticality"],
        "skipped": False,
        "findings": findings,
        # BUG-209: candidate ≠ committed durable resolver incident.
        "incident_created": False,
        "incident_candidate": bool(actionable),
        "incident_committed": False,
        "incidents": [
            {
                "target": spec["target"],
                "site": spec.get("site", "default"),
                "check": f["check"],
                "status": f["status"],
                "evidence_backed": True,
                "observation_time": f["observation_time"],
            }
            for f in actionable
        ],
        "fabricated": False,
        "grafana_required": False,
        "authority": "none",
        "processed_at": now,
        "observation_time": max((f["observation_time"] for f in findings if f["observation_time"] is not None), default=None),
    }


def _device_key(site, target):
    return f"{site}\x1f{target}"


def _inspection_schema(db):
    """AUD-002: site-scoped schedule/latest identity. Legacy target-only rows are quarantined."""
    db.execute(
        """CREATE TABLE IF NOT EXISTS continuous_inspection_latest (
            site TEXT NOT NULL, target TEXT NOT NULL, observed REAL, result TEXT,
            PRIMARY KEY(site, target))"""
    )
    db.execute(
        """CREATE TABLE IF NOT EXISTS continuous_inspection_schedule (
            site TEXT NOT NULL, target TEXT NOT NULL,
            next_due REAL NOT NULL,
            last_attempt REAL,
            last_success REAL,
            attempts_hour INTEGER NOT NULL,
            window_start REAL NOT NULL,
            PRIMARY KEY(site, target))"""
    )
    db.execute(
        """CREATE TABLE IF NOT EXISTS continuous_inspection_ambiguous (
            legacy_target TEXT PRIMARY KEY, observed REAL, result TEXT, reason TEXT NOT NULL)"""
    )
    # Migrate pre-site schemas once: target-only rows cannot be attributed safely.
    latest_cols = {r[1] for r in db.execute("PRAGMA table_info(continuous_inspection_latest)")}
    if latest_cols and "site" not in latest_cols:
        rows = db.execute("SELECT target,observed,result FROM continuous_inspection_latest").fetchall()
        # REM-003: idempotent upgrade — leftover legacy tables must not block rename.
        db.execute("DROP TABLE IF EXISTS continuous_inspection_latest_legacy")
        db.execute("ALTER TABLE continuous_inspection_latest RENAME TO continuous_inspection_latest_legacy")
        db.execute(
            """CREATE TABLE continuous_inspection_latest (
                site TEXT NOT NULL, target TEXT NOT NULL, observed REAL, result TEXT,
                PRIMARY KEY(site, target))"""
        )
        for target, observed, result in rows:
            db.execute(
                """INSERT OR REPLACE INTO continuous_inspection_ambiguous(legacy_target,observed,result,reason)
                   VALUES (?,?,?,?)""",
                (target, observed, result, "missing_site_on_upgrade"),
            )
    sched_cols = {r[1] for r in db.execute("PRAGMA table_info(continuous_inspection_schedule)")}
    if sched_cols and "site" not in sched_cols:
        db.execute("DROP TABLE IF EXISTS continuous_inspection_schedule_legacy")
        db.execute("ALTER TABLE continuous_inspection_schedule RENAME TO continuous_inspection_schedule_legacy")
        db.execute(
            """CREATE TABLE continuous_inspection_schedule (
                site TEXT NOT NULL, target TEXT NOT NULL,
                next_due REAL NOT NULL,
                last_attempt REAL,
                last_success REAL,
                attempts_hour INTEGER NOT NULL,
                window_start REAL NOT NULL,
                PRIMARY KEY(site, target))"""
        )


def _schedule_allows(db, spec, now):
    """AUD-013: atomically claim a polling slot before expensive device work."""
    row = db.execute(
        "SELECT next_due,last_attempt,last_success,attempts_hour,window_start FROM continuous_inspection_schedule WHERE site=? AND target=?",
        (spec["site"], spec["target"]),
    ).fetchone()
    claimed_due = now + spec["interval_seconds"]
    if row is None:
        try:
            db.execute(
                """INSERT INTO continuous_inspection_schedule(site,target,next_due,last_attempt,last_success,attempts_hour,window_start)
                   VALUES (?,?,?,?,NULL,1,?)""",
                (spec["site"], spec["target"], claimed_due, now, now),
            )
        except sqlite3.IntegrityError:
            return False, None
        return True, None
    next_due, last_attempt, last_success, attempts_hour, window_start = row
    if now < next_due:
        return False, last_success if last_success is not None else last_attempt
    if now - window_start >= 3600:
        attempts_hour, window_start = 0, now
    if attempts_hour >= spec["max_poll_per_hour"]:
        return False, last_success if last_success is not None else last_attempt
    claimed_attempts = attempts_hour + 1
    # Compare-and-swap on next_due so concurrent workers cannot double-claim.
    if db.execute(
        """UPDATE continuous_inspection_schedule
           SET next_due=?, last_attempt=?, attempts_hour=?, window_start=?
           WHERE site=? AND target=? AND next_due=?""",
        (claimed_due, now, claimed_attempts, window_start, spec["site"], spec["target"], next_due),
    ).rowcount != 1:
        return False, last_success if last_success is not None else last_attempt
    return True, last_attempt


def _schedule_record(db, spec, now, success):
    """Update success bookkeeping after a claimed poll; do not re-consume budget."""
    if success:
        db.execute(
            """UPDATE continuous_inspection_schedule
               SET last_success=? WHERE site=? AND target=? AND last_attempt=?""",
            (now, spec["site"], spec["target"], now),
        )


def _ci_fingerprint(site, target, check):
    return hashlib.sha256(f"continuous:{site}:{target}:{check}".encode()).hexdigest()


_CI_RESOLVABLE_PHASES = frozenset(("diagnosing", "analysis_running", "planning", "planning_running", "resolving", "escalated"))
_CI_WRITE_PHASES = frozenset(("dispatching", "awaiting_approval", "verifying", "verification_review", "review_running"))


def _ci_has_active_physical_work(db, tables, incident, generation):
    """AUD-004: never close a case that still owns physical write authority."""
    if "resolver_cases" in tables:
        row = db.execute(
            "SELECT phase,operation FROM resolver_cases WHERE id=? AND generation=?",
            (incident, generation),
        ).fetchone()
        if not row:
            return True
        phase, operation = row
        if phase in _CI_WRITE_PHASES:
            return True
        if operation is not None:
            return True
    if "recovery_reservations" in tables:
        if db.execute(
            "SELECT 1 FROM recovery_reservations WHERE incident=? AND generation=? LIMIT 1",
            (incident, generation),
        ).fetchone():
            return True
    if "forward_sequence_bindings" in tables and "forward_step_tokens" in tables:
        if db.execute(
            """SELECT 1 FROM forward_sequence_bindings b
               JOIN forward_step_tokens f ON f.sequence_id=b.sequence_id
               WHERE b.incident=? AND b.generation=? LIMIT 1""",
            (incident, generation),
        ).fetchone():
            return True
    return False


def _ci_lifecycle_resolve(db, tables, incident, generation, phase, detail, now):
    """Canonical CI close: generation/phase CAS, episode + incident sync, audit log."""
    if phase not in _CI_RESOLVABLE_PHASES:
        return False
    if _ci_has_active_physical_work(db, tables, incident, generation):
        return False
    if db.execute(
        "UPDATE resolver_cases SET phase='resolved',detail=?,last_received=? WHERE id=? AND generation=? AND phase=?",
        (detail, now, incident, generation, phase),
    ).rowcount != 1:
        return False
    if "resolver_episodes" in tables:
        cols = {r[1] for r in db.execute("PRAGMA table_info(resolver_episodes)")}
        if {"ended", "outcome", "incident", "generation"} <= cols:
            db.execute(
                "UPDATE resolver_episodes SET ended=COALESCE(ended,?),outcome=COALESCE(outcome,'resolved') WHERE incident=? AND generation=?",
                (now, incident, generation),
            )
    if "incidents" in tables:
        db.execute("UPDATE incidents SET state=?,updated=? WHERE id=?", ("resolved", now, incident))
    db.execute("CREATE TABLE IF NOT EXISTS ci_recovery_observations (incident TEXT,generation INTEGER,observed REAL,PRIMARY KEY(incident,generation))")
    db.execute("INSERT OR REPLACE INTO ci_recovery_observations VALUES (?,?,?)",(incident,generation,now))
    if "resolver_log" in tables:
        try:
            db.execute(
                "INSERT INTO resolver_log(incident,phase,detail,observed) VALUES (?,?,?,?)",
                (incident, "resolved", detail[:1000], now),
            )
        except sqlite3.Error:
            pass
    return True


def _ci_current_result(db, tables, result):
    if "continuous_inspection_latest" not in tables:
        return True  # legacy direct-call compatibility
    row = db.execute("SELECT result FROM continuous_inspection_latest WHERE site=? AND target=?", (result.get("site"),result.get("target"))).fetchone()
    if not row:
        return False
    current = json.loads(row[0])
    return current.get("findings") == result.get("findings") and current.get("incidents") == result.get("incidents")


def continuous_inspection_resolve_recovered(database, results, now=None):
    """Resolve open CI cases when verified healthy evidence replaces the candidate.

    AUD-003: require evidence=True (not merely healthy+fresh).
    AUD-004: refuse close while physical write ownership is active; use lifecycle CAS.
    AUD-017: resolve each check fingerprint independently.
    """
    now = time.time() if now is None else now
    resolved = []
    with closing(sqlite3.connect(database)) as db, db:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "resolver_cases" not in tables:
            return resolved
        db.execute("BEGIN IMMEDIATE")
        for result in results:
            if result.get("skipped") or not _ci_current_result(db,tables,result):
                continue
            site = result.get("site")
            target = result.get("target")
            if site not in KNOWN_SITES or not isinstance(target, str):
                continue
            # AUD-017: aggregate incident_candidate must not block per-check recovery.
            for finding in result.get("findings") or []:
                if finding.get("fresh") is not True:
                    continue
                if finding.get("evidence") is not True:
                    continue
                if finding.get("status") not in ("healthy", "ok", "up"):
                    continue
                check = finding.get("check")
                if not isinstance(check, str):
                    continue
                obs_time = finding.get("observation_time")
                if not _finite_stamp(obs_time):
                    continue
                if obs_time > now + 5 or now - obs_time > _OBSERVATION_TTL:
                    continue
                fingerprint = _ci_fingerprint(site, target, check)
                rows = db.execute(
                    """SELECT id,generation,phase,started,attempt_at FROM resolver_cases
                       WHERE fingerprint=? AND phase NOT IN ('resolved','observing')""",
                    (fingerprint,),
                ).fetchall()
                for incident, generation, phase, started, attempt_at in rows:
                    # Observation must be newer than case start and any repair attempt.
                    floor = started if _finite_stamp(started) else 0
                    if _finite_stamp(attempt_at) and attempt_at > floor:
                        floor = attempt_at
                    if obs_time <= floor:
                        continue
                    detail = "Continuous inspection recovered; verified evidence-backed close"
                    if _ci_lifecycle_resolve(db, tables, incident, generation, phase, detail, now):
                        resolved.append(incident)
        return resolved


def continuous_inspection_commit_incidents(database, results, now=None):
    """Commit candidate incidents into durable resolver tables with fingerprint dedup (BUG-209)."""
    now = time.time() if now is None else now
    committed = []
    with closing(sqlite3.connect(database)) as db, db:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "resolver_cases" not in tables or "incidents" not in tables:
            return committed
        db.execute("BEGIN IMMEDIATE")
        # Fail closed when settings are missing, unknown, or emergency stop is engaged.
        if "resolver_settings" not in tables:
            return committed
        settings = db.execute("SELECT data FROM resolver_settings WHERE id=1").fetchone()
        try:
            policy = json.loads(settings[0]) if settings else {}
        except (TypeError, ValueError, json.JSONDecodeError):
            return committed
        if not isinstance(policy, dict) or policy.get("emergency_stop") is not False:
            return committed
        for result in results:
            if result.get("skipped") or not result.get("incident_candidate") or not _ci_current_result(db,tables,result):
                continue
            for item in result.get("incidents") or []:
                site = item.get("site")
                if site not in KNOWN_SITES:
                    continue
                stamp = item.get("observation_time")
                if not _finite_stamp(stamp) or not -5 <= now-stamp <= _OBSERVATION_TTL:
                    continue
                fingerprint = _ci_fingerprint(site, item["target"], item["check"])
                active = db.execute(
                    """SELECT id FROM resolver_cases WHERE fingerprint=? AND phase NOT IN ('resolved','observing') LIMIT 1""",
                    (fingerprint,),
                ).fetchone()
                if active:
                    continue
                incident = "ci-" + hashlib.sha256(f"{fingerprint}:{now}".encode()).hexdigest()[:32]
                labels = {
                    "alertname": f"continuous_{item['check']}",
                    "target": item["target"],
                    "site": site,
                    "check": item["check"],
                    "status": item["status"],
                }
                event = {
                    "id": incident,
                    "fingerprint": fingerprint,
                    "received": now,
                    "status": "firing",
                    "labels": labels,
                    "origin": "continuous_inspection",
                    "observation_time": item.get("observation_time"),
                }
                if db.execute("SELECT 1 FROM resolver_cases WHERE id=?", (incident,)).fetchone():
                    continue
                # grafana='none': CI is not Grafana-owned; avoid firing-gated Jira reopen semantics.
                db.execute(
                    """INSERT INTO resolver_cases(id,fingerprint,phase,generation,attempts,operation,next_at,started,attempt_at,grafana,last_received,detail)
                       VALUES (?,?,'diagnosing',1,0,NULL,?,?,NULL,'none',?,?)""",
                    (incident, fingerprint, now, now, now, "Continuous inspection candidate; evidence-backed"),
                )
                db.execute(
                    "INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?)",
                    (incident, json.dumps(event), "queued", now, now, str(uuid.uuid4()), "", ""),
                )
                if "resolver_episodes" in tables:
                    db.execute(
                        "INSERT INTO resolver_episodes VALUES (?,?,?,?,NULL,NULL)",
                        (incident, 1, fingerprint, now),
                    )
                committed.append(incident)
                result["incident_committed"] = True
                result["incident_created"] = True
    return committed


def continuous_inspection_collect(
    database,
    enrollment,
    observations=None,
    last_polled=None,
    now=None,
    *,
    observation_reader=None,
    commit_incidents=False,
):
    """Collect inspections. Environment/static maps are test injection only (BUG-208/215)."""
    now = time.time() if now is None else now
    specs = continuous_inspection_enrollment(enrollment)
    if observation_reader is not None and not callable(observation_reader):
        raise ValueError("Invalid observation_reader")
    if observations is not None and not isinstance(observations, dict):
        raise ValueError("Invalid observations")
    last_polled = last_polled if isinstance(last_polled, dict) else {}
    results = []
    if observation_reader is not None:
        # Claim polling slots before network I/O; never hold a write lock during reads.
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            _inspection_schema(db)
            due = [spec for spec in specs if _schedule_allows(db, spec, now)[0]]
        observations = {}
        for spec in due:
            observations[f"{spec['site']}:{spec['target']}"] = _resolve_observation(spec, {}, observation_reader, {})
        observation_reader = None
        claimed = {(spec["site"], spec["target"]) for spec in due}
    else:
        claimed = None
    with closing(sqlite3.connect(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        _inspection_schema(db)
        try:
            results = _continuous_inspection_collect_locked(
                db, specs, observations, last_polled, now, observation_reader, claimed
            )
            db.commit()
        except Exception:
            db.rollback()
            raise
    if commit_incidents:
        continuous_inspection_resolve_recovered(database, results, now)
        continuous_inspection_commit_incidents(database, results, now)
    return results


def _usable_observation(obs, checks=None):
    """REM-004: each enrolled check needs status + finite observed before write."""
    if not isinstance(obs, dict):
        return False
    required = list(checks) if checks else [k for k, v in obs.items() if isinstance(v, dict)]
    if not required:
        return False
    for check in required:
        sample = obs.get(check)
        if not isinstance(sample, dict):
            return False
        if not isinstance(sample.get("status"), str) or not sample["status"]:
            return False
        if not _finite_stamp(sample.get("observed")):
            return False
    return True


def _resolve_observation(spec, observations, observation_reader, target_counts):
    if observation_reader is not None:
        try:
            return observation_reader(spec)
        except Exception:
            return None
    obs_map = observations or {}
    canonical = f"{spec['site']}:{spec['target']}"
    obs = obs_map.get(canonical)
    if obs is None and isinstance(obs_map.get(spec["site"]), dict):
        obs = obs_map[spec["site"]].get(spec["target"])
    if obs is None and target_counts.get(spec["target"], 0) == 1:
        obs = obs_map.get(spec["target"])
    return obs


def _continuous_inspection_collect_locked(db, specs, observations, last_polled, now, observation_reader, claimed=None):
    results = []
    active = set()
    target_counts = {}
    for spec in specs:
        target_counts[spec["target"]] = target_counts.get(spec["target"], 0) + 1
    for spec in specs:
        active.add((spec["site"], spec["target"]))
        # Resolve observation before claiming budget so missing feeds cannot burn slots
        # or overwrite the last valid snapshot with fabricated unknowns.
        obs = _resolve_observation(spec, observations, observation_reader, target_counts)
        if not _usable_observation(obs, spec["checks"]):
            results.append({
                "target": spec["target"],
                "site": spec["site"],
                "skipped": True,
                "reason": "observation_unavailable",
                "incident_created": False,
                "incident_candidate": False,
                "incident_committed": False,
                "authority": "none",
                "processed_at": now,
            })
            continue
        allowed, schedule_last = ((spec["site"], spec["target"]) in claimed, None) if claimed is not None else _schedule_allows(db, spec, now)
        if not allowed:
            results.append({
                "target": spec["target"],
                "site": spec["site"],
                "skipped": True,
                "reason": "schedule_or_rate_budget",
                "incident_created": False,
                "incident_candidate": False,
                "incident_committed": False,
                "authority": "none",
                "processed_at": now,
            })
            # BUG-215: retain last valid evidence on skip — do not overwrite latest.
            continue
        # NEW-010: schedule CAS already claimed next_due — do not re-skip on interval
        # (that would burn the slot without _schedule_record refund).
        result = evaluate_inspection(spec, obs, now, None)
        if result.get("skipped"):
            results.append(result)
            continue
        prior = db.execute(
            "SELECT observed,result FROM continuous_inspection_latest WHERE site=? AND target=?",
            (spec["site"], spec["target"]),
        ).fetchone()
        # Preserve monotonic sample ordering: never restamp older observation as newer.
        obs_time = result.get("observation_time")
        store_stamp = obs_time if _finite_stamp(obs_time) else now
        if prior:
            previous = json.loads(prior[1])
            old_checks = {f["check"]: f for f in previous.get("findings", [])}
            # Reject the entire mixed batch if any check regresses; never drive
            # lifecycle transitions from a partially superseded observation.
            regressed = any(
                f["check"] in old_checks
                and _finite_stamp(old_checks[f["check"]].get("observation_time"))
                and (not _finite_stamp(f.get("observation_time"))
                     or f["observation_time"] < old_checks[f["check"]]["observation_time"])
                for f in result["findings"]
            )
        else:
            regressed = False
        if regressed or (prior and prior[0] >= store_stamp):
            _schedule_record(db, spec, now, success=False)
            results.append({**result, "skipped": True, "reason": "non_monotonic_observation", "incident_candidate": False, "incidents": []})
            continue
        results.append(result)
        db.execute(
            "INSERT OR REPLACE INTO continuous_inspection_latest(site,target,observed,result) VALUES (?,?,?,?)",
            (spec["site"], spec["target"], store_stamp, json.dumps(result)),
        )
        _schedule_record(db, spec, now, success=True)
    for site, target in db.execute("SELECT site,target FROM continuous_inspection_latest").fetchall():
        if (site, target) not in active:
            db.execute(
                "DELETE FROM continuous_inspection_latest WHERE site=? AND target=? AND observed<=?",
                (site, target, now),
            )
            db.execute(
                "DELETE FROM continuous_inspection_schedule WHERE site=? AND target=?",
                (site, target),
            )
    return results


def continuous_inspection_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='continuous_inspection_latest'").fetchone():
            return {"targets": [], "authority": "none", "fabricated": False, "grafana_required": False}
        cols = {r[1] for r in db.execute("PRAGMA table_info(continuous_inspection_latest)")}
        if "site" not in cols:
            return {
                "targets": [],
                "authority": "none",
                "fabricated": False,
                "grafana_required": False,
                "status": "ambiguous_legacy_schema",
            }
        rows = db.execute(
            "SELECT site,target,observed,result FROM continuous_inspection_latest ORDER BY site,target LIMIT 128"
        ).fetchall()
        ambiguous = []
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='continuous_inspection_ambiguous'").fetchone():
            ambiguous = db.execute(
                "SELECT legacy_target,observed,reason FROM continuous_inspection_ambiguous LIMIT 128"
            ).fetchall()
    targets = []
    for site, target, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= _OBSERVATION_TTL:
            value["status"] = "stale"
            value["incident_candidate"] = False
            value["actionable"] = False
        for finding in value.get("findings", []):
            observed = finding.get("observation_time")
            if not _finite_stamp(observed) or not -5 <= now - observed <= _OBSERVATION_TTL:
                finding.update(status="stale", fresh=False, evidence=False)
        value["incidents"] = [
            item for item in value.get("incidents", [])
            if any(f.get("check") == item.get("check") and f.get("fresh") is True
                   and f.get("evidence") is True for f in value.get("findings", []))
        ]
        value["incident_candidate"] = bool(value["incidents"])
        value["authority"] = "none"
        value["fabricated"] = False
        targets.append({"site": site, "target": target, "observed": stamp, **value})
    return {
        "targets": targets,
        "ambiguous_legacy": [
            {"target": t, "observed": o, "reason": r, "authority": "none"} for t, o, r in ambiguous
        ],
        "authority": "none",
        "fabricated": False,
        "grafana_required": False,
    }


def continuous_inspection_worker(observation_reader=None):
    """BUG-208: env supplies enrollment/config only; live observations via reader or DB transport."""
    import os
    while True:
        try:
            from .worker_inputs import env_flag, env_json
            if env_flag("INFRAOPS_CONTINUOUS_INSPECTION_ENABLED"):
                enrollment = env_json("INFRAOPS_CONTINUOUS_INSPECTION_ENROLLMENT", "[]")
                # Explicit test injection only — never treat OBSERVATIONS as production live feed.
                inject = os.environ.get("INFRAOPS_CONTINUOUS_INSPECTION_TEST_INJECT") == "1"
                observations = (
                    live_payload_or_skip(
                        "INFRAOPS_CONTINUOUS_INSPECTION_TEST_INJECT",
                        "INFRAOPS_CONTINUOUS_INSPECTION_OBSERVATIONS",
                        "{}",
                    )
                    if inject
                    else None
                )
                continuous_inspection_collect(
                    DB,
                    enrollment,
                    observations=observations,
                    observation_reader=observation_reader,
                    commit_incidents=os.environ.get("INFRAOPS_CONTINUOUS_INSPECTION_COMMIT") == "1",
                )
        except Exception as exc:
            log_worker_failure("continuous_inspection", exc)
        time.sleep(60)
