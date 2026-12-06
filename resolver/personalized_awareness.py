"""F93: owner-approved infrastructure context — never implicit execution authorization."""
from .worker_diagnostics import log_worker_failure
import json
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
FACT_KINDS = frozenset((
    "preferred_wan",
    "device_name",
    "device_location",
    "network_design",
    "important_service",
    "limitation",
    "maintenance_preference",
    "planned_hardware",
))
FACT_STATES = frozenset(("confirmed", "planned", "expired"))


def personalized_awareness_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 256:
        raise ValueError("Invalid awareness enrollment")
    result, seen = [], set()
    for entry in entries:
        required = {"fact_id", "kind", "value", "state"}
        if not isinstance(entry, dict) or not required.issubset(entry) or set(entry) - required - {"expires_at", "site_id"}:
            raise ValueError("Invalid awareness fact")
        fact_id, kind, value, state = entry["fact_id"], entry["kind"], entry["value"], entry["state"]
        if not isinstance(fact_id, str) or not _ID.fullmatch(fact_id) or fact_id in seen:
            raise ValueError("Invalid fact_id")
        if kind not in FACT_KINDS or state not in FACT_STATES:
            raise ValueError("Invalid fact kind/state")
        if not isinstance(value, str) or not 1 <= len(value) <= 256:
            raise ValueError("Invalid fact value")
        expires = entry.get("expires_at")
        if expires is not None and type(expires) not in (int, float):
            raise ValueError("Invalid expires_at")
        site_id = entry.get("site_id")
        if site_id is not None and (not isinstance(site_id, str) or site_id not in ("bernolakovo", "malachov", "shared")):
            raise ValueError("Invalid site_id")
        seen.add(fact_id)
        result.append({
            "fact_id": fact_id,
            "kind": kind,
            "value": value,
            "state": state,
            "expires_at": expires,
            "site_id": site_id,
        })
    return result


def project_awareness(enrollment, now=None):
    now = time.time() if now is None else now
    facts = personalized_awareness_enrollment(enrollment)
    active, expired, planned = [], [], []
    for fact in facts:
        item = {**fact, "execution_authorization": False}
        if fact["state"] == "expired" or (fact["expires_at"] is not None and fact["expires_at"] <= now):
            item["state"] = "expired"
            expired.append(item)
        elif fact["state"] == "planned":
            planned.append(item)
        else:
            active.append(item)
    return {
        "confirmed": active,
        "planned": planned,
        "expired": expired,
        "execution_authorization": False,
        "authority": "none",
    }


def personalized_awareness_collect(database, enrollment, now=None):
    now = time.time() if now is None else now
    result = project_awareness(enrollment, now)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS personalized_awareness_latest (scope TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed FROM personalized_awareness_latest WHERE scope=?", ("owner",)).fetchone()
        if prior and prior[0] >= now:
            return
        db.execute(
            "INSERT OR REPLACE INTO personalized_awareness_latest VALUES (?,?,?)",
            ("owner", now, json.dumps(result)),
        )


def personalized_awareness_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='personalized_awareness_latest'"
        ).fetchone():
            return {"confirmed": [], "planned": [], "expired": [], "authority": "none", "execution_authorization": False}
        row = db.execute(
            "SELECT observed,result FROM personalized_awareness_latest WHERE scope=? LIMIT 1", ("owner",)
        ).fetchone()
    if not row:
        return {"confirmed": [], "planned": [], "expired": [], "authority": "none", "execution_authorization": False}
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 86400:
        value["status"] = "stale"
    value["authority"] = "none"
    value["execution_authorization"] = False
    value["observed"] = stamp
    return value


def personalized_awareness_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_PERSONALIZED_AWARENESS_ENABLED") == "1":
                personalized_awareness_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_PERSONALIZED_AWARENESS_ENROLLMENT", "[]")),
                )
        except Exception as exc:
            log_worker_failure('personalized_awareness', exc)
        time.sleep(300)
