"""F141: continuous proactive inspection of enrolled infrastructure — not alert-driven only."""
from .worker_inputs import live_payload_or_skip, env_json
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
        max_poll = entry.get("max_poll_per_hour", max(1, 3600 // interval))
        if type(max_poll) is not int or not 1 <= max_poll <= 120:
            raise ValueError("Invalid max_poll_per_hour")
        if 3600 // interval > max_poll:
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


def _inspection_schema(db):
    db.execute(
        """CREATE TABLE IF NOT EXISTS continuous_inspection_latest (
            target TEXT PRIMARY KEY, observed REAL, result TEXT)"""
    )
    db.execute(
        """CREATE TABLE IF NOT EXISTS continuous_inspection_schedule (
            target TEXT PRIMARY KEY,
            next_due REAL NOT NULL,
            last_attempt REAL,
            last_success REAL,
            attempts_hour INTEGER NOT NULL,
            window_start REAL NOT NULL)"""
    )


def _schedule_allows(db, spec, now):
    row = db.execute(
        "SELECT next_due,last_attempt,last_success,attempts_hour,window_start FROM continuous_inspection_schedule WHERE target=?",
        (spec["target"],),
    ).fetchone()
    if row is None:
        return True, None
    next_due, last_attempt, last_success, attempts_hour, window_start = row
    if now < next_due:
        return False, last_success if last_success is not None else last_attempt
    if now - window_start >= 3600:
        attempts_hour, window_start = 0, now
        db.execute(
            "UPDATE continuous_inspection_schedule SET attempts_hour=?,window_start=? WHERE target=?",
            (0, now, spec["target"]),
        )
    if attempts_hour >= spec["max_poll_per_hour"]:
        return False, last_success if last_success is not None else last_attempt
    return True, last_attempt


def _schedule_record(db, spec, now, success):
    row = db.execute(
        "SELECT attempts_hour,window_start FROM continuous_inspection_schedule WHERE target=?",
        (spec["target"],),
    ).fetchone()
    if row is None:
        attempts_hour, window_start = 0, now
    else:
        attempts_hour, window_start = row
        if now - window_start >= 3600:
            attempts_hour, window_start = 0, now
    attempts_hour += 1
    next_due = now + spec["interval_seconds"]
    if success:
        db.execute(
            """INSERT INTO continuous_inspection_schedule(target,next_due,last_attempt,last_success,attempts_hour,window_start)
               VALUES (?,?,?,?,?,?)
               ON CONFLICT(target) DO UPDATE SET
                 next_due=excluded.next_due,
                 last_attempt=excluded.last_attempt,
                 last_success=excluded.last_success,
                 attempts_hour=excluded.attempts_hour,
                 window_start=excluded.window_start""",
            (spec["target"], next_due, now, now, attempts_hour, window_start),
        )
    else:
        db.execute(
            """INSERT INTO continuous_inspection_schedule(target,next_due,last_attempt,last_success,attempts_hour,window_start)
               VALUES (?,?,?,?,?,?)
               ON CONFLICT(target) DO UPDATE SET
                 next_due=excluded.next_due,
                 last_attempt=excluded.last_attempt,
                 attempts_hour=excluded.attempts_hour,
                 window_start=excluded.window_start""",
            (spec["target"], next_due, now, None, attempts_hour, window_start),
        )


def _ci_fingerprint(site, target, check):
    return hashlib.sha256(f"continuous:{site}:{target}:{check}".encode()).hexdigest()


def continuous_inspection_resolve_recovered(database, results, now=None):
    """Resolve open CI cases when fresh healthy evidence replaces the candidate."""
    now = time.time() if now is None else now
    resolved = []
    with closing(sqlite3.connect(database)) as db, db:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "resolver_cases" not in tables:
            return resolved
        db.execute("BEGIN IMMEDIATE")
        for result in results:
            if result.get("skipped") or result.get("incident_candidate"):
                continue
            site = result.get("site")
            target = result.get("target")
            if site not in KNOWN_SITES or not isinstance(target, str):
                continue
            for finding in result.get("findings") or []:
                if finding.get("fresh") is not True:
                    continue
                if finding.get("status") not in ("healthy", "ok", "up"):
                    continue
                check = finding.get("check")
                if not isinstance(check, str):
                    continue
                fingerprint = _ci_fingerprint(site, target, check)
                rows = db.execute(
                    """SELECT id,generation,phase FROM resolver_cases
                       WHERE fingerprint=? AND phase NOT IN ('resolved','escalated','observing')""",
                    (fingerprint,),
                ).fetchall()
                for incident, generation, phase in rows:
                    if db.execute(
                        "UPDATE resolver_cases SET phase='resolved',detail=?,last_received=? WHERE id=? AND generation=? AND phase=?",
                        ("Continuous inspection recovered; evidence-backed close", now, incident, generation, phase),
                    ).rowcount != 1:
                        continue
                    if "resolver_episodes" in tables:
                        cols = {r[1] for r in db.execute("PRAGMA table_info(resolver_episodes)")}
                        if {"ended", "outcome", "incident", "generation"} <= cols:
                            db.execute(
                                "UPDATE resolver_episodes SET ended=COALESCE(ended,?),outcome=COALESCE(outcome,'resolved') WHERE incident=? AND generation=?",
                                (now, incident, generation),
                            )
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
        for result in results:
            if not result.get("incident_candidate"):
                continue
            for item in result.get("incidents") or []:
                site = item.get("site")
                if site not in KNOWN_SITES:
                    continue
                fingerprint = _ci_fingerprint(site, item["target"], item["check"])
                active = db.execute(
                    """SELECT id FROM resolver_cases WHERE fingerprint=? AND phase NOT IN ('resolved','escalated','observing') LIMIT 1""",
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
    with closing(sqlite3.connect(database)) as db, db:
        _inspection_schema(db)
        db.execute("BEGIN IMMEDIATE")
        active = set()
        for spec in specs:
            active.add(spec["target"])
            allowed, schedule_last = _schedule_allows(db, spec, now)
            if not allowed:
                results.append({
                    "target": spec["target"],
                    "site": spec.get("site", "default"),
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
            if observation_reader is not None:
                try:
                    obs = observation_reader(spec)
                except Exception:
                    obs = {}
            else:
                obs = (observations or {}).get(spec["target"])
            polled = last_polled.get(spec["target"], schedule_last)
            result = evaluate_inspection(spec, obs, now, polled)
            results.append(result)
            if result.get("skipped"):
                continue
            prior = db.execute(
                "SELECT observed FROM continuous_inspection_latest WHERE target=?",
                (spec["target"],),
            ).fetchone()
            # Preserve monotonic sample ordering: never restamp older observation as newer.
            obs_time = result.get("observation_time")
            store_stamp = obs_time if _finite_stamp(obs_time) else now
            if prior and prior[0] > store_stamp:
                _schedule_record(db, spec, now, success=False)
                continue
            db.execute(
                "INSERT OR REPLACE INTO continuous_inspection_latest VALUES (?,?,?)",
                (spec["target"], store_stamp, json.dumps(result)),
            )
            _schedule_record(db, spec, now, success=True)
        for (target,) in db.execute("SELECT target FROM continuous_inspection_latest").fetchall():
            if target not in active:
                db.execute("DELETE FROM continuous_inspection_latest WHERE target=? AND observed<=?", (target, now))
                db.execute("DELETE FROM continuous_inspection_schedule WHERE target=?", (target,))
    if commit_incidents:
        continuous_inspection_resolve_recovered(database, results, now)
        continuous_inspection_commit_incidents(database, results, now)
    return results


def continuous_inspection_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='continuous_inspection_latest'").fetchone():
            return {"targets": [], "authority": "none", "fabricated": False, "grafana_required": False}
        rows = db.execute("SELECT target,observed,result FROM continuous_inspection_latest ORDER BY target LIMIT 128").fetchall()
    targets = []
    for target, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= _OBSERVATION_TTL:
            value["status"] = "stale"
            value["incident_candidate"] = False
            value["actionable"] = False
        value["authority"] = "none"
        value["fabricated"] = False
        targets.append({"target": target, "observed": stamp, **value})
    return {"targets": targets, "authority": "none", "fabricated": False, "grafana_required": False}


def continuous_inspection_worker(observation_reader=None):
    """BUG-208: env supplies enrollment/config only; live observations via reader or DB transport."""
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_CONTINUOUS_INSPECTION_ENABLED") == "1":
                enrollment = json.loads(os.environ.get("INFRAOPS_CONTINUOUS_INSPECTION_ENROLLMENT", "[]"))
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
            print("Continuous inspection:", type(exc).__name__, flush=True)
        time.sleep(60)
