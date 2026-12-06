"""F144: select diagnostic workflows — deterministic runbooks first; AI only when useful and bounded."""
import json
import re
import sqlite3
import time
from contextlib import closing

from .troubleshooting import DIAGNOSTIC_CHECKS, investigation_plan

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
RUNBOOKS = frozenset((
    "network_link",
    "dns_udp",
    "dns_dot",
    "dns_doh",
    "docker_state",
    "service_state",
    "application",
    "monitoring",
    "wan_path",
    "wifi_client",
    "storage_health",
))


def diagnostic_workflow_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 64:
        raise ValueError("Invalid diagnostic workflow enrollment")
    result, seen = [], set()
    for entry in entries:
        required = {"workflow_id", "incident_type", "device_type", "runbook", "ai_allowed"}
        if not isinstance(entry, dict) or not required.issubset(entry) or set(entry) - required - {"site_id", "criticality", "max_tool_calls", "max_ai_cost"}:
            raise ValueError("Invalid workflow")
        wid, itype, dtype, runbook, ai = (
            entry["workflow_id"], entry["incident_type"], entry["device_type"], entry["runbook"], entry["ai_allowed"]
        )
        if not isinstance(wid, str) or not _ID.fullmatch(wid) or wid in seen:
            raise ValueError("Invalid workflow_id")
        if any(not isinstance(v, str) or not _ID.fullmatch(v) for v in (itype, dtype)):
            raise ValueError("Invalid incident/device type")
        if runbook not in RUNBOOKS:
            raise ValueError("Unsupported runbook")
        if ai is not True and ai is not False:
            raise ValueError("Invalid ai_allowed")
        site_id = entry.get("site_id")
        if site_id is not None and site_id not in ("bernolakovo", "malachov", "shared"):
            raise ValueError("Invalid site_id")
        criticality = entry.get("criticality", "normal")
        if criticality not in ("critical", "high", "normal", "low"):
            raise ValueError("Invalid criticality")
        max_tools = entry.get("max_tool_calls", 4)
        max_cost = entry.get("max_ai_cost", 1.0)
        if type(max_tools) is not int or not 0 <= max_tools <= 16:
            raise ValueError("Invalid max_tool_calls")
        if type(max_cost) not in (int, float) or not 0 <= max_cost <= 100:
            raise ValueError("Invalid max_ai_cost")
        seen.add(wid)
        result.append({
            "workflow_id": wid,
            "incident_type": itype,
            "device_type": dtype,
            "runbook": runbook,
            "ai_allowed": ai,
            "site_id": site_id,
            "criticality": criticality,
            "max_tool_calls": max_tools,
            "max_ai_cost": float(max_cost),
        })
    return result


def select_diagnostic_workflow(enrollment, incident, evidence, previous_incidents=None):
    workflows = diagnostic_workflow_enrollment(enrollment)
    if not isinstance(incident, dict) or not {"incident_type", "device_type"}.issubset(incident):
        raise ValueError("Invalid incident")
    if not isinstance(evidence, dict):
        raise ValueError("Invalid evidence")
    previous_incidents = previous_incidents if isinstance(previous_incidents, list) else []
    itype, dtype = incident["incident_type"], incident["device_type"]
    site = incident.get("site_id")
    matches = [
        w for w in workflows
        if w["incident_type"] == itype and w["device_type"] == dtype and (w["site_id"] is None or w["site_id"] == site)
    ]
    if not matches:
        return {
            "selected": None,
            "mode": "unsupported",
            "use_ai": False,
            "authority": "none",
            "reason": "no_enrolled_workflow",
        }
    # Prefer deterministic runbooks; history boosts exact prior success.
    def score(w):
        hist = sum(1 for p in previous_incidents if isinstance(p, dict) and p.get("workflow_id") == w["workflow_id"] and p.get("success") is True)
        crit = {"critical": 3, "high": 2, "normal": 1, "low": 0}[w["criticality"]]
        return (hist, crit, 0 if w["ai_allowed"] is False else -1)

    selected = sorted(matches, key=score, reverse=True)[0]
    # Map evidence dict/list into troubleshooting observation rows.
    if isinstance(evidence.get("observations"), list):
        observations = evidence["observations"]
    else:
        observations = [
            {"check": k, **v} if isinstance(v, dict) else {"check": k, "status": "unknown"}
            for k, v in evidence.items() if k not in ("ambiguous", "observations")
        ]
    ts_remaining = [selected["runbook"]] if selected["runbook"] in DIAGNOSTIC_CHECKS else ["application"]
    plan = investigation_plan(observations, ts_remaining, tool_budget=selected["max_tool_calls"], cost_budget=selected["max_ai_cost"])
    use_ai = bool(selected["ai_allowed"] and plan.get("next_check") is None and evidence.get("ambiguous") is True)
    return {
        "selected": selected["workflow_id"],
        "runbook": selected["runbook"],
        "mode": "deterministic" if not use_ai else "ai_assisted",
        "use_ai": use_ai,
        "max_tool_calls": selected["max_tool_calls"],
        "max_ai_cost": selected["max_ai_cost"],
        "plan": plan,
        "bounded": True,
        "authority": "none",
    }


def diagnostic_workflow_collect(database, enrollment, incident, evidence, previous_incidents=None, now=None):
    now = time.time() if now is None else now
    result = select_diagnostic_workflow(enrollment, incident, evidence, previous_incidents)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS diagnostic_workflow_latest (scope TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            "INSERT OR REPLACE INTO diagnostic_workflow_latest VALUES (?,?,?)",
            ("latest", now, json.dumps(result)),
        )
    return result


def diagnostic_workflow_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='diagnostic_workflow_latest'").fetchone():
            return {"latest": None, "authority": "none", "bounded": True}
        row = db.execute("SELECT observed,result FROM diagnostic_workflow_latest WHERE scope=? LIMIT 1", ("latest",)).fetchone()
    if not row:
        return {"latest": None, "authority": "none", "bounded": True}
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 3600:
        value["status"] = "stale"
    value["authority"] = "none"
    value["bounded"] = True
    return {"latest": value, "observed": stamp, "authority": "none", "bounded": True}


def diagnostic_workflow_selection_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_DIAGNOSTIC_WORKFLOW_ENABLED") == "1":
                incident = json.loads(os.environ.get("INFRAOPS_DIAGNOSTIC_WORKFLOW_INCIDENT", "{}"))
                if incident:
                    diagnostic_workflow_collect(
                        DB,
                        json.loads(os.environ.get("INFRAOPS_DIAGNOSTIC_WORKFLOW_ENROLLMENT", "[]")),
                        incident,
                        json.loads(os.environ.get("INFRAOPS_DIAGNOSTIC_WORKFLOW_EVIDENCE", "{}")),
                        json.loads(os.environ.get("INFRAOPS_DIAGNOSTIC_WORKFLOW_HISTORY", "[]")),
                    )
        except Exception as exc:
            print("Diagnostic workflow selection:", type(exc).__name__, flush=True)
        time.sleep(60)
