"""F95: owner-context dashboard widgets prioritizing real critical incidents."""
from .worker_diagnostics import log_worker_failure
import json
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PRIMARY_WIDGETS = (
    "starlink_teltonika",
    "mikrotik_network",
    "zyxel_wifi",
    "technitium_dns",
    "qnap_plex",
    "fibaro_hc3",
    "bernolakovo",
    "malachov",
    "nuc_control_plane",
    "local_ai",
    "jira_incidents",
)


def personal_dashboard_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 1:
        raise ValueError("Personal dashboard enrollment requires at most one profile")
    if not entries:
        return [{"favorites": [], "locale": "en", "widgets": list(PRIMARY_WIDGETS)}]
    entry = entries[0]
    allowed = {"favorites", "locale", "widgets", "favorite_actions"}
    if not isinstance(entry, dict) or set(entry) - allowed:
        raise ValueError("Invalid dashboard profile")
    locale = entry.get("locale", "en")
    if locale not in ("en", "sk"):
        raise ValueError("Unsupported locale")
    widgets = entry.get("widgets") or list(PRIMARY_WIDGETS)
    if not isinstance(widgets, list) or not widgets or len(widgets) > 32 or any(w not in PRIMARY_WIDGETS for w in widgets):
        raise ValueError("Invalid widgets")
    favorites = entry.get("favorites") or []
    if not isinstance(favorites, list) or len(favorites) > 32 or any(
        not isinstance(f, str) or not _ID.fullmatch(f) for f in favorites
    ):
        raise ValueError("Invalid favorites")
    actions = entry.get("favorite_actions") or []
    if not isinstance(actions, list) or len(actions) > 16 or any(
        not isinstance(a, str) or not _ID.fullmatch(a) for a in actions
    ):
        raise ValueError("Invalid favorite_actions")
    return [{
        "favorites": list(favorites),
        "locale": locale,
        "widgets": list(widgets),
        "favorite_actions": list(actions),
    }]


def build_personal_dashboard(enrollment, packs):
    profile = personal_dashboard_enrollment(enrollment)[0]
    if not isinstance(packs, dict):
        raise ValueError("Invalid dashboard packs")
    incidents = packs.get("incidents") if isinstance(packs.get("incidents"), list) else []
    critical = [
        i for i in incidents
        if isinstance(i, dict) and str(i.get("severity", "")).lower() in ("critical", "high")
    ]
    recommendations = packs.get("recommendations") if isinstance(packs.get("recommendations"), list) else []
    widgets = []
    for name in profile["widgets"]:
        data = packs.get(name) if isinstance(packs.get(name), dict) else {}
        widgets.append({
            "id": name,
            "status": data.get("status", "unknown"),
            "summary": data.get("summary"),
            "favorite": name in profile["favorites"] or any(
                f in name for f in profile["favorites"]
            ),
        })
    return {
        "locale": profile["locale"],
        "widgets": widgets,
        "favorites": profile["favorites"],
        "favorite_actions": profile["favorite_actions"],
        "critical_incidents": critical[:32],
        "generic_recommendations_deprioritized": True,
        "recommendations": recommendations[:8] if not critical else [],
        "supported_locales": ["en", "sk"],
        "fake_telemetry": False,
        "authority": "none",
    }


def personal_dashboard_collect(database, enrollment, packs, now=None):
    now = time.time() if now is None else now
    result = build_personal_dashboard(enrollment, packs)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS personal_dashboard_latest (scope TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed FROM personal_dashboard_latest WHERE scope=?", ("owner",)).fetchone()
        if prior and prior[0] >= now:
            return
        db.execute(
            "INSERT OR REPLACE INTO personal_dashboard_latest VALUES (?,?,?)",
            ("owner", now, json.dumps(result)),
        )


def personal_dashboard_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='personal_dashboard_latest'").fetchone():
            return {"widgets": [], "authority": "none", "fake_telemetry": False, "supported_locales": ["en", "sk"]}
        row = db.execute("SELECT observed,result FROM personal_dashboard_latest WHERE scope=? LIMIT 1", ("owner",)).fetchone()
    if not row:
        return {"widgets": [], "authority": "none", "fake_telemetry": False, "supported_locales": ["en", "sk"]}
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 1800:
        value["status"] = "stale"
    value["authority"] = "none"
    value["fake_telemetry"] = False
    value["observed"] = stamp
    return value


def personal_dashboard_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_PERSONAL_DASHBOARD_ENABLED") == "1":
                personal_dashboard_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_PERSONAL_DASHBOARD_ENROLLMENT", "[]")),
                    json.loads(os.environ.get("INFRAOPS_PERSONAL_DASHBOARD_PACKS", "{}")),
                )
        except Exception as exc:
            log_worker_failure('personal_dashboard', exc)
        time.sleep(120)
