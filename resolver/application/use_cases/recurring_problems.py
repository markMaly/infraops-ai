"""Detect recurring incidents and expose a problem-management view."""
import hashlib
import json
import os
import time

from resolver.application.use_cases.workspace_events import workspace_publish_event
from resolver.application.ports.workspace_store import workspace_port_ensure_schema as workspace_ensure_schema, workspace_port_sqlite as workspace_sqlite


def recurring_problem_config(environ=None):
    env = os.environ if environ is None else environ
    def _int(name, default, lo, hi):
        raw = env.get(name)
        try:
            value = int(raw) if raw not in (None, "") else default
        except (TypeError, ValueError):
            value = default
        return value if lo <= value <= hi else default
    return {
        "window_seconds": _int("INFRAOPS_RECURRENCE_WINDOW_SECONDS", 14 * 86400, 3600, 90 * 86400),
        "threshold": _int("INFRAOPS_RECURRENCE_THRESHOLD", 3, 2, 50),
        "auto_create_jira": env.get("INFRAOPS_JIRA_PROBLEM_AUTO_CREATE") == "1",
    }


def recurring_problem_detect(database, *, now=None, service=None, persist=True, incidents=None):
    workspace_ensure_schema(database)
    stamp = time.time() if now is None else now
    cfg = recurring_problem_config()
    window_start = stamp - cfg["window_seconds"]
    groups = {}
    seen = {}

    def _remember(scoped, marker, item):
        known = seen.get(scoped)
        if known is None:
            known = set()
            seen[scoped] = known
            if scoped not in groups:
                groups[scoped] = {"count": 0, "sources": [], "sample": item}
        if marker in known:
            return
        known.add(marker)
        bucket = groups[scoped]
        bucket["count"] += 1
        if len(bucket["sources"]) < 20:
            bucket["sources"].append(item)

    with workspace_sqlite(database) as db:
        previous_factory = db.row_factory
        db.row_factory = None
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "resolver_episodes" in tables:
            try:
                for fingerprint, incident, started in db.execute("SELECT fingerprint, incident, started FROM resolver_episodes"):
                    if started is not None and float(started) < window_start:
                        continue
                    key = fingerprint or "unknown"
                    bucket = groups.get(key)
                    item = {"source": "local", "incident": incident}
                    if bucket is None:
                        groups[key] = {"count": 1, "sources": [item], "sample": item}
                    else:
                        bucket["count"] += 1
                        if len(bucket["sources"]) < 20:
                            bucket["sources"].append(item)
            except Exception:
                pass
        if incidents is not None:
            incident_rows = incidents
        elif "incidents" in tables:
            incident_rows = []
            for incident_id, raw, created in db.execute("SELECT id, event, created FROM incidents WHERE created IS NULL OR created>=?", (window_start,)):
                event = {}
                try:
                    event = json.loads(raw) if isinstance(raw, str) else {}
                except Exception:
                    event = {}
                incident_rows.append({"id": incident_id, "event": event, "created": created})
        else:
            incident_rows = []
        for item in incident_rows:
            created = item.get("created")
            if created is not None and float(created) < window_start:
                continue
            labels = item.get("labels") if isinstance(item.get("labels"), dict) else {}
            if not labels:
                event = item.get("event") if isinstance(item.get("event"), dict) else {}
                labels = event.get("labels") if isinstance(event.get("labels"), dict) else {}
            incident_id = item.get("id")
            key = labels.get("service") or labels.get("alertname") or incident_id
            site = labels.get("site") or "default"
            environment = labels.get("environment") or "default"
            scoped = str(key) + "|" + str(site) + "|" + str(environment)
            if service and key != service:
                continue
            marker = "incident:" + str(incident_id)
            known = seen.get(scoped)
            if known is not None and marker in known:
                continue
            source = None
            bucket = groups.get(scoped)
            if bucket is None or len(bucket["sources"]) < 20:
                source = {"source": "local", "incident": incident_id, "site": site, "environment": environment, "service": key}
            _remember(scoped, marker, source or {"source": "local", "incident": incident_id})
        if "jira_history_issues" in tables:
            for issue_key, issue_service, summary, created, site, environment in db.execute("SELECT issue_key, service, summary, created, site, environment FROM jira_history_issues WHERE accessible=1 AND (created IS NULL OR created>=?)", (window_start,)):
                if created is not None and float(created) < window_start:
                    continue
                key = issue_service or summary or issue_key
                site = site or "default"
                environment = environment or "default"
                scoped = str(key) + "|" + str(site) + "|" + str(environment)
                if service and key != service:
                    continue
                _remember(scoped, "jira:" + str(issue_key), {"source": "jira", "issue_key": issue_key, "site": site, "environment": environment, "service": key})
        db.row_factory = previous_factory
    findings = []
    for key, bucket in groups.items():
        if bucket["count"] < cfg["threshold"]:
            continue
        sample = bucket["sample"]
        service_name = sample.get("service") or str(key).split("|")[0]
        ident = hashlib.sha256(f"{key}:{cfg['window_seconds']}".encode()).hexdigest()
        recommendation = (
            str(service_name) + " occurred " + str(bucket["count"]) + " times in the configured window. "
            "Collect scoped recovery and dependency evidence before identifying a common cause."
        )
        finding = {
            "id": ident,
            "fingerprint": key,
            "service": service_name,
            "site": sample.get("site"),
            "environment": sample.get("environment"),
            "occurrences": bucket["count"],
            "window_seconds": cfg["window_seconds"],
            "sources": bucket["sources"],
            "repeated_temporary_fixes": None,
            "recovery_failure_evidence": "INSUFFICIENT_EVIDENCE",
            "recommendation": recommendation,
            "jira_problem_created": False,
            "auto_create_jira": cfg["auto_create_jira"],
        }
        findings.append(finding)
        if persist:
            with workspace_sqlite(database) as db, db:
                db.execute(
                    "INSERT INTO recurring_problems(id,fingerprint,service,window_seconds,occurrences,recommendation,jira_problem_key,created,updated) "
                    "VALUES (?,?,?,?,?,?,NULL,?,?) ON CONFLICT(id) DO UPDATE SET occurrences=excluded.occurrences,recommendation=excluded.recommendation,updated=excluded.updated",
                    (ident, key, service_name, cfg["window_seconds"], bucket["count"], recommendation, stamp, stamp),
                )
            workspace_publish_event(database, "problem.recurring_detected", ident, {"service": key, "occurrences": bucket["count"]}, now=stamp)
    return {
        "problems": findings,
        "threshold": cfg["threshold"],
        "window_seconds": cfg["window_seconds"],
        "jira_created_because_threshold": False,
        "authority": "none",
    }


def recurring_problem_view(database, *, environment=None, user_id=None, detected=None):
    workspace_ensure_schema(database)
    detected = detected if isinstance(detected, dict) else recurring_problem_detect(database)
    active = sorted(detected["problems"], key=lambda item: (-item["occurrences"], item["id"]))[:50]
    ids = [item["id"] for item in active]
    stored = {}
    if ids:
        placeholders = ",".join("?" for _ in ids)
        with workspace_sqlite(database) as db:
            for row in db.execute(
                "SELECT p.id,p.fingerprint,p.service,p.occurrences,p.recommendation,"
                "CASE WHEN j.accessible=1 THEN p.jira_problem_key ELSE NULL END AS jira_problem_key,p.updated "
                "FROM recurring_problems p LEFT JOIN jira_history_issues j ON j.issue_key=p.jira_problem_key "
                "WHERE p.id IN (" + placeholders + ") ORDER BY p.occurrences DESC,p.id",
                ids,
            ):
                stored[row["id"]] = dict(row)
    rows = []
    for item in active:
        row = stored.get(item["id"]) or {
            "id": item["id"],
            "fingerprint": item.get("fingerprint"),
            "service": item.get("service"),
            "occurrences": item.get("occurrences"),
            "recommendation": item.get("recommendation"),
            "jira_problem_key": None,
            "updated": None,
        }
        rows.append(row)
    return {
        "problems": [row for row in rows if not environment or (row["fingerprint"] or "").endswith("|" + environment) or "|" not in str(row["fingerprint"] or "") or str(row["fingerprint"]).split("|")[-1] in ("default", environment)],
        "duplicate_problem_creation_prevented": True,
        "user_id": user_id,
        "environment": environment,
        "authority": "none",
    }


def recurring_problem_bind_jira(database, problem_id, issue_key):
    workspace_ensure_schema(database)
    with workspace_sqlite(database) as db, db:
        row = db.execute("SELECT jira_problem_key FROM recurring_problems WHERE id=?", (problem_id,)).fetchone()
        if not row:
            raise ValueError("unknown_problem")
        if row["jira_problem_key"]:
            return {"bound": False, "duplicate": True, "issue_key": row["jira_problem_key"]}
        db.execute("UPDATE recurring_problems SET jira_problem_key=?, updated=? WHERE id=?", (issue_key, time.time(), problem_id))
    return {"bound": True, "duplicate": False, "issue_key": issue_key, "write_requires_separate_authorization": True}
