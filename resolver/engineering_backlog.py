"""F103: engineering backlog intelligence from recurring problems — proposals only, no self-deploy."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json
import json
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
OPPORTUNITY_KINDS = frozenset((
    "missing_zyxel_diagnostics",
    "unsupported_mikrotik_operations",
    "repeated_recovery_failures",
    "missing_monitoring",
    "poor_incident_classification",
    "incomplete_device_adapters",
    "missing_ui_workflows",
    "excessive_ai_costs",
    "weak_test_coverage",
))


def engineering_backlog_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 1:
        raise ValueError("Backlog enrollment requires at most one policy")
    if not entries:
        return [{"jira_publish": False, "auto_modify_code": False}]
    entry = entries[0]
    if not isinstance(entry, dict) or set(entry) != {"jira_publish", "auto_modify_code"}:
        raise ValueError("Invalid backlog policy")
    if entry["auto_modify_code"] is not False:
        raise ValueError("JARVIS must not automatically modify production code")
    if entry["jira_publish"] is not True and entry["jira_publish"] is not False:
        raise ValueError("Invalid jira_publish")
    return [{"jira_publish": bool(entry["jira_publish"]), "auto_modify_code": False}]


def analyze_engineering_opportunities(enrollment, signals):
    policy = engineering_backlog_enrollment(enrollment)[0]
    if not isinstance(signals, list) or len(signals) > 256:
        raise ValueError("Invalid signals")
    proposals = []
    for signal in signals:
        if not isinstance(signal, dict) or not {"kind", "fingerprint", "occurrences", "summary"}.issubset(signal):
            raise ValueError("Invalid signal")
        kind, fp, occ, summary = signal["kind"], signal["fingerprint"], signal["occurrences"], signal["summary"]
        if kind not in OPPORTUNITY_KINDS:
            raise ValueError("Unsupported opportunity kind")
        if not isinstance(fp, str) or not _ID.fullmatch(fp):
            raise ValueError("Invalid fingerprint")
        if type(occ) not in (int, float) or occ < 2:
            continue  # require recurrence
        if not isinstance(summary, str) or not 1 <= len(summary) <= 256:
            raise ValueError("Invalid summary")
        proposals.append({
            "kind": kind,
            "fingerprint": fp,
            "occurrences": int(occ),
            "summary": summary,
            "proposal_only": True,
            "jira_ticket": {"enabled": policy["jira_publish"], "created": False} if policy["jira_publish"] else None,
        })
    return {
        "proposals": proposals[:64],
        "auto_modify_code": False,
        "auto_merge": False,
        "auto_deploy": False,
        "jira_publish": policy["jira_publish"],
        "authority": "none",
    }


def engineering_backlog_collect(database, enrollment, signals, now=None):
    now = time.time() if now is None else now
    result = analyze_engineering_opportunities(enrollment, signals)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS engineering_backlog_latest (scope TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed FROM engineering_backlog_latest WHERE scope=?", ("backlog",)).fetchone()
        if prior and prior[0] >= now:
            return
        db.execute(
            "INSERT OR REPLACE INTO engineering_backlog_latest VALUES (?,?,?)",
            ("backlog", now, json.dumps(result)),
        )


def engineering_backlog_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='engineering_backlog_latest'").fetchone():
            return {"proposals": [], "authority": "none", "auto_modify_code": False, "auto_merge": False, "auto_deploy": False}
        row = db.execute("SELECT observed,result FROM engineering_backlog_latest WHERE scope=? LIMIT 1", ("backlog",)).fetchone()
    if not row:
        return {"proposals": [], "authority": "none", "auto_modify_code": False, "auto_merge": False, "auto_deploy": False}
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 86400:
        value["status"] = "stale"
    value["authority"] = "none"
    value["auto_modify_code"] = False
    value["auto_merge"] = False
    value["auto_deploy"] = False
    value["observed"] = stamp
    return value


def engineering_backlog_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_ENGINEERING_BACKLOG_ENABLED") == "1":
                signals = live_payload_or_skip(
                    "INFRAOPS_ENGINEERING_BACKLOG_TEST_INJECT",
                    "INFRAOPS_ENGINEERING_BACKLOG_SIGNALS",
                    "[]",
                )
                if signals is not None:
                    engineering_backlog_collect(
                        DB,
                        env_json("INFRAOPS_ENGINEERING_BACKLOG_ENROLLMENT", "[]"),
                        signals,
                    )
        except Exception as exc:
            log_worker_failure('engineering_backlog', exc)
        time.sleep(600)
