"""F98: unified maintenance calendar for enrolled equipment with DNS redundancy guards."""
from .worker_diagnostics import log_worker_failure
import json
import math
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
ITEM_KINDS = frozenset((
    "mikrotik_routeros",
    "zyxel_firmware",
    "technitium",
    "ubuntu",
    "docker",
    "qnap",
    "plex",
    "fibaro",
    "certificate",
    "backup_validation",
    "battery_replacement",
))


def maintenance_calendar_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 128:
        raise ValueError("Invalid maintenance calendar enrollment")
    result, seen = [], set()
    for entry in entries:
        required = {"item_id", "kind", "target", "window"}
        if not isinstance(entry, dict) or not required.issubset(entry) or set(entry) - required - {"depends_on", "dns_role", "jira_enabled"}:
            raise ValueError("Invalid maintenance item")
        item_id, kind, target, window = entry["item_id"], entry["kind"], entry["target"], entry["window"]
        if not isinstance(item_id, str) or not _ID.fullmatch(item_id) or item_id in seen:
            raise ValueError("Invalid item_id")
        if kind not in ITEM_KINDS:
            raise ValueError("Unsupported maintenance kind")
        if not isinstance(target, str) or not _ID.fullmatch(target):
            raise ValueError("Invalid target")
        if not isinstance(window, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", window):
            raise ValueError("Invalid window")
        depends = entry.get("depends_on") or []
        if not isinstance(depends, list) or len(depends) > 16 or any(
            not isinstance(d, str) or not _ID.fullmatch(d) for d in depends
        ):
            raise ValueError("Invalid depends_on")
        dns_role = entry.get("dns_role")
        if dns_role is not None and dns_role not in ("dns1", "dns2"):
            raise ValueError("Invalid dns_role")
        jira = entry.get("jira_enabled", False)
        if jira is not True and jira is not False:
            raise ValueError("Invalid jira_enabled")
        seen.add(item_id)
        result.append({
            "item_id": item_id,
            "kind": kind,
            "target": target,
            "window": window,
            "depends_on": list(depends),
            "dns_role": dns_role,
            "jira_enabled": jira,
        })
    return result


def plan_maintenance_calendar(enrollment, scheduled_windows=None):
    """Block simultaneous DNS1/DNS2 maintenance; optional Jira proposals only."""
    items = maintenance_calendar_enrollment(enrollment)
    scheduled_windows = scheduled_windows if isinstance(scheduled_windows, dict) else {}
    by_window = {}
    def interval(name):
        value = scheduled_windows.get(name)
        if not isinstance(value, dict):
            return None
        start, end = value.get("start"), value.get("end")
        if any(type(x) not in (int, float) or not math.isfinite(x) for x in (start, end)) or start >= end:
            return None
        return start, end
    def overlaps(a, b):
        if a == b:
            return True
        left, right = interval(a), interval(b)
        return left is None or right is None or max(left[0], right[0]) < min(left[1], right[1])
    by_id = {i["item_id"]: i for i in items}
    def dependency_conflict(item, stack=()):
        if item["item_id"] in stack:
            return "dependency_cycle"
        for dep in item["depends_on"]:
            parent = by_id.get(dep)
            if parent is None:
                return "unknown_dependency"
            problem = dependency_conflict(parent, (*stack, item["item_id"]))
            if problem:
                return problem
            a, b = interval(parent["window"]), interval(item["window"])
            if a is None or b is None or a[1] > b[0]:
                return "dependency_order_unverified"
        return None
    blocked = []
    planned = []
    jira_proposals = []
    for item in items:
        window_busy = scheduled_windows.get(item["window"]) if isinstance(scheduled_windows.get(item["window"]), list) else []
        conflict = dependency_conflict(item)
        if item["dns_role"] in ("dns1", "dns2"):
            peers = [x for x in items if x["dns_role"] in ("dns1", "dns2") and x["item_id"] != item["item_id"] and overlaps(x["window"], item["window"])]
            if peers or any(isinstance(x, dict) and x.get("dns_role") in ("dns1", "dns2") for x in window_busy):
                conflict = "simultaneous_dns_maintenance"
        if item["dns_role"] and interval(item["window"]) is None and not conflict:
            conflict = "dns_window_time_unverified"
        entry = {**item, "conflict": conflict, "automatic_apply": False, "authority": "none"}
        if conflict:
            blocked.append(entry)
        else:
            planned.append(entry)
            by_window.setdefault(item["window"], []).append(item["item_id"])
            if item["jira_enabled"]:
                jira_proposals.append({
                    "item_id": item["item_id"],
                    "kind": item["kind"],
                    "target": item["target"],
                    "proposal_only": True,
                })
    return {
        "planned": planned,
        "blocked": blocked,
        "jira_proposals": jira_proposals,
        "simultaneous_dns_maintenance": False,
        "automatic_apply": False,
        "authority": "none",
    }


def maintenance_calendar_collect(database, enrollment, scheduled_windows=None, now=None):
    now = time.time() if now is None else now
    result = plan_maintenance_calendar(enrollment, scheduled_windows)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS maintenance_calendar_latest (scope TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed FROM maintenance_calendar_latest WHERE scope=?", ("calendar",)).fetchone()
        if prior and prior[0] >= now:
            return
        db.execute(
            "INSERT OR REPLACE INTO maintenance_calendar_latest VALUES (?,?,?)",
            ("calendar", now, json.dumps(result)),
        )


def maintenance_calendar_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='maintenance_calendar_latest'"
        ).fetchone():
            return {"planned": [], "blocked": [], "authority": "none", "simultaneous_dns_maintenance": False, "automatic_apply": False}
        row = db.execute(
            "SELECT observed,result FROM maintenance_calendar_latest WHERE scope=? LIMIT 1", ("calendar",)
        ).fetchone()
    if not row:
        return {"planned": [], "blocked": [], "authority": "none", "simultaneous_dns_maintenance": False, "automatic_apply": False}
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 86400:
        value["status"] = "stale"
    value["authority"] = "none"
    value["simultaneous_dns_maintenance"] = False
    value["automatic_apply"] = False
    value["observed"] = stamp
    return value


def maintenance_calendar_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_MAINTENANCE_CALENDAR_ENABLED") == "1":
                maintenance_calendar_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_MAINTENANCE_CALENDAR_ENROLLMENT", "[]")),
                    json.loads(os.environ.get("INFRAOPS_MAINTENANCE_CALENDAR_WINDOWS", "{}")),
                )
        except Exception as exc:
            log_worker_failure('maintenance_calendar', exc)
        time.sleep(300)
