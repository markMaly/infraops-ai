"""F96: personalized daily/weekly infrastructure briefings — changes only, no noise."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json
import json
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
TOPICS = frozenset((
    "internet_stability",
    "wan_failovers",
    "dns_availability",
    "wireless_degradation",
    "switch_port_errors",
    "storage_concerns",
    "smarthome_failures",
    "incident_recurrence",
    "pending_maintenance",
    "certificate_expiration",
    "ai_usage",
    "jira_status",
))


def infrastructure_briefing_enrollment(entries):
    if not isinstance(entries, list) or len(entries) != 1:
        raise ValueError("Briefing enrollment requires exactly one profile")
    entry = entries[0]
    required = {"period", "topics", "notify"}
    if not isinstance(entry, dict) or set(entry) != required:
        raise ValueError("Invalid briefing profile")
    period, topics, notify = entry["period"], entry["topics"], entry["notify"]
    if period not in ("daily", "weekly"):
        raise ValueError("Invalid period")
    if not isinstance(topics, list) or not topics or len(topics) > 16 or any(t not in TOPICS for t in topics):
        raise ValueError("Invalid topics")
    if notify not in ("none", "digest", "critical_only"):
        raise ValueError("Invalid notify preference")
    return [{"period": period, "topics": list(topics), "notify": notify}]


def generate_briefing(enrollment, findings, previous_fingerprints=None):
    profile = infrastructure_briefing_enrollment(enrollment)[0]
    if not isinstance(findings, list) or len(findings) > 128:
        raise ValueError("Invalid findings")
    previous = set(previous_fingerprints or [])
    if any(not isinstance(p, str) or not _ID.fullmatch(p) for p in previous):
        raise ValueError("Invalid previous fingerprints")
    meaningful = []
    for finding in findings:
        if not isinstance(finding, dict) or not {"topic", "fingerprint", "summary"}.issubset(finding):
            raise ValueError("Invalid finding")
        topic, fp, summary = finding["topic"], finding["fingerprint"], finding["summary"]
        if topic not in profile["topics"] or topic not in TOPICS:
            continue
        if not isinstance(fp, str) or not _ID.fullmatch(fp):
            raise ValueError("Invalid fingerprint")
        if not isinstance(summary, str) or not 1 <= len(summary) <= 256:
            raise ValueError("Invalid summary")
        if fp in previous:
            continue  # skip repetitive noise
        meaningful.append({
            "topic": topic,
            "fingerprint": fp,
            "summary": summary,
            "severity": finding.get("severity") if isinstance(finding.get("severity"), str) else "info",
        })
    if profile["notify"] == "critical_only":
        meaningful = [m for m in meaningful if m["severity"] in ("critical", "high")]
    elif profile["notify"] == "none":
        # Still generate the report body; notification channel suppressed.
        pass
    return {
        "period": profile["period"],
        "notify": profile["notify"],
        "findings": meaningful[:64],
        "repetitive_noise_suppressed": True,
        "notification_suppressed": profile["notify"] == "none",
        "authority": "none",
    }


def infrastructure_briefing_collect(database, enrollment, findings, previous_fingerprints=None, now=None):
    now = time.time() if now is None else now
    result = generate_briefing(enrollment, findings, previous_fingerprints)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS infrastructure_briefing_latest (period TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        period = result["period"]
        prior = db.execute("SELECT observed FROM infrastructure_briefing_latest WHERE period=?", (period,)).fetchone()
        if prior and prior[0] >= now:
            return
        db.execute(
            "INSERT OR REPLACE INTO infrastructure_briefing_latest VALUES (?,?,?)",
            (period, now, json.dumps(result)),
        )


def infrastructure_briefing_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='infrastructure_briefing_latest'"
        ).fetchone():
            return {"briefings": [], "authority": "none", "repetitive_noise_suppressed": True}
        rows = db.execute(
            "SELECT period,observed,result FROM infrastructure_briefing_latest ORDER BY period LIMIT 4"
        ).fetchall()
    briefings = []
    for period, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 604800:
            value["status"] = "stale"
        value["authority"] = "none"
        briefings.append({"period": period, "observed": stamp, **value})
    return {"briefings": briefings, "authority": "none", "repetitive_noise_suppressed": True}


def infrastructure_briefing_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_INFRASTRUCTURE_BRIEFING_ENABLED") == "1":
                findings = live_payload_or_skip(
                    "INFRAOPS_INFRASTRUCTURE_BRIEFING_TEST_INJECT",
                    "INFRAOPS_INFRASTRUCTURE_BRIEFING_FINDINGS",
                    "[]",
                )
                seen = live_payload_or_skip(
                    "INFRAOPS_INFRASTRUCTURE_BRIEFING_TEST_INJECT",
                    "INFRAOPS_INFRASTRUCTURE_BRIEFING_SEEN",
                    "[]",
                )
                if findings is not None and seen is not None:
                    infrastructure_briefing_collect(
                        DB,
                        env_json("INFRAOPS_INFRASTRUCTURE_BRIEFING_ENROLLMENT", "[]"),
                        findings,
                        seen,
                    )
        except Exception as exc:
            log_worker_failure('infrastructure_briefing', exc)
        time.sleep(3600)
