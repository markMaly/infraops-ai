"""F144: select diagnostic workflows — deterministic runbooks first; AI only when useful and bounded."""
from .worker_diagnostics import log_worker_failure
import json
import re
import sqlite3
import time
from contextlib import closing

from .troubleshooting import DIAGNOSTIC_CHECKS, investigation_plan
from .worker_inputs import live_payload_or_skip, env_json, substantive_payload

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
    """BUG-232: persist per incident/generation; refuse out-of-order overwrite."""
    if evidence is None:
        return {
            "status": "unavailable",
            "reason": "live_collector_not_configured",
            "authority": "none",
            "fabricated": False,
        }
    now = time.time() if now is None else now
    incident_id = incident.get("incident_id") or incident.get("id")
    generation = incident.get("generation", 1)
    if not isinstance(incident_id, str) or not _ID.fullmatch(incident_id):
        raise ValueError("Invalid incident identity for persistence")
    if type(generation) is not int or generation < 1:
        raise ValueError("Invalid generation")
    # History must match the live incident context.
    previous_incidents = previous_incidents if isinstance(previous_incidents, list) else []
    for prior in previous_incidents:
        if not isinstance(prior, dict):
            raise ValueError("Invalid previous incident history")
        if prior.get("site_id") not in (None, incident.get("site_id")):
            raise ValueError("History not scoped to live incident context")
    result = select_diagnostic_workflow(enrollment, incident, evidence, previous_incidents)
    scope = f"{incident.get('site_id') or 'default'}:{incident_id}:{generation}"
    result = {**result, "incident_id": incident_id, "generation": generation, "scope": scope}
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS diagnostic_workflow_latest (
                scope TEXT PRIMARY KEY, observed REAL, result TEXT, generation INTEGER NOT NULL)"""
        )
        db.execute("BEGIN IMMEDIATE")
        cols = {r[1] for r in db.execute("PRAGMA table_info(diagnostic_workflow_latest)")}
        if "generation" not in cols:
            db.execute("ALTER TABLE diagnostic_workflow_latest ADD COLUMN generation INTEGER NOT NULL DEFAULT 0")
        if incident.get("live_case") is True:
            current=db.execute("SELECT generation,phase FROM resolver_cases WHERE id=?",(incident_id,)).fetchone()
            if not current or current[0]!=generation or current[1] in ("resolved","escalated","observing"):
                return {"status":"superseded","authority":"none"}
        prior = db.execute(
            "SELECT observed,generation,result FROM diagnostic_workflow_latest WHERE scope=?", (scope,)
        ).fetchone()
        if prior and (prior[0] >= now or prior[1] > generation):
            return json.loads(prior[2])
        db.execute(
            "INSERT OR REPLACE INTO diagnostic_workflow_latest(scope,observed,result,generation) VALUES (?,?,?,?)",
            (scope, now, json.dumps(result), generation),
        )
    return result


def diagnostic_workflow_snapshot(database, now=None, incident_id=None, generation=None, site_id=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='diagnostic_workflow_latest'").fetchone():
            return {"latest": None, "workflows": [], "authority": "none", "bounded": True}
        cols = {r[1] for r in db.execute("PRAGMA table_info(diagnostic_workflow_latest)")}
        clauses, params = [], []
        if incident_id is not None:
            clauses.append("json_extract(result,'$.incident_id')=?")
            params.append(incident_id)
        if generation is not None:
            clauses.append("json_extract(result,'$.generation')=?")
            params.append(generation)
        if site_id is not None:
            clauses.append("substr(scope,1,?)=?")
            params.extend((len(site_id)+1,site_id+":"))
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        rows = db.execute("SELECT scope,observed,result FROM diagnostic_workflow_latest"+where+" ORDER BY observed DESC LIMIT ?", (*params,16 if incident_id is not None else 64)).fetchall()
    workflows = []
    latest = None
    for scope, stamp, raw in rows:
        value = json.loads(raw)
        if incident_id is not None and value.get("incident_id") != incident_id:
            continue
        if generation is not None and value.get("generation") != generation:
            continue
        if site_id is not None and scope != f"{site_id}:{value.get('incident_id')}:{value.get('generation')}":
            continue
        if len(workflows) >= (16 if incident_id is not None else 64):
            break
        if not -5 <= now - stamp <= 3600:
            value["status"] = "stale"
        value["authority"] = "none"
        value["bounded"] = True
        entry = {"scope": scope, "observed": stamp, **value}
        workflows.append(entry)
        if latest is None:
            latest = entry
    return {"latest": latest, "workflows": workflows, "authority": "none", "bounded": True}


def diagnostic_live_cases(database, enrollment, now=None):
    """Read enrolled active cases and persisted, fresh inspection evidence only."""
    now = time.time() if now is None else now
    workflows = diagnostic_workflow_enrollment(enrollment)
    with closing(sqlite3.connect(database)) as db:
        tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"resolver_cases", "incidents", "continuous_inspection_latest"} <= tables:
            return []
        db.execute("BEGIN")  # bind incident generation and inspection data to one read snapshot
        cols = {r[1] for r in db.execute("PRAGMA table_info(continuous_inspection_latest)")}
        if "site" not in cols:
            return []
        rows = db.execute("""SELECT c.id,c.generation,i.event,c.started FROM resolver_cases c
            JOIN incidents i ON i.id=c.id WHERE c.phase NOT IN ('resolved','escalated','observing')
            ORDER BY c.last_received DESC LIMIT 64""").fetchall()
        output = []
        for ident, generation, raw, started in rows:
            try:
                labels = json.loads(raw).get("labels", {})
                site, target = labels.get("site"), labels.get("target")
                itype = labels.get("incident_type") or labels.get("check")
                dtype = labels.get("device_type")
                if site not in ("bernolakovo", "malachov", "shared") or not isinstance(target, str):
                    continue
                matches = [w for w in workflows if w["incident_type"] == itype and w["site_id"] in (None, site)]
                if dtype is None and len({w["device_type"] for w in matches}) == 1:
                    dtype = matches[0]["device_type"]
                if not any(w["device_type"] == dtype for w in matches):
                    continue
                sample = db.execute("SELECT result FROM continuous_inspection_latest WHERE site=? AND target=?",
                                    (site, target)).fetchone()
                if not sample:
                    continue
                observations = []
                for f in json.loads(sample[0]).get("findings", []):
                    stamp = f.get("observation_time")
                    if type(stamp) in (int, float) and type(started) in (int, float) and stamp >= started and -5 <= now - stamp <= 900 and f.get("evidence") is True and f.get("fresh") is True:
                        observations.append({"check": f["check"], "status": f["status"], "observed": stamp})
                if observations:
                    output.append(({"incident_id": ident, "generation": generation, "site_id": site,
                                    "incident_type": itype, "device_type": dtype, "live_case": True},
                                   {"observations": observations}))
            except (ValueError, TypeError, KeyError, AttributeError):
                continue
        return output


def diagnostic_workflow_selection_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_DIAGNOSTIC_WORKFLOW_ENABLED") == "1":
                incident = live_payload_or_skip("INFRAOPS_DIAGNOSTIC_WORKFLOW_TEST_INJECT", "INFRAOPS_DIAGNOSTIC_WORKFLOW_INCIDENT", "{}")
                evidence = live_payload_or_skip("INFRAOPS_DIAGNOSTIC_WORKFLOW_TEST_INJECT", "INFRAOPS_DIAGNOSTIC_WORKFLOW_EVIDENCE", "{}")
                if incident is None and evidence is None:
                    enrollment = env_json("INFRAOPS_DIAGNOSTIC_WORKFLOW_ENROLLMENT", "[]")
                    for live_incident, live_evidence in diagnostic_live_cases(DB, enrollment):
                        diagnostic_workflow_collect(DB, enrollment, live_incident, live_evidence)
                elif substantive_payload(incident) and substantive_payload(evidence):
                    diagnostic_workflow_collect(
                        DB,
                        json.loads(os.environ.get("INFRAOPS_DIAGNOSTIC_WORKFLOW_ENROLLMENT", "[]")),
                        incident,
                        evidence,
                        json.loads(os.environ.get("INFRAOPS_DIAGNOSTIC_WORKFLOW_HISTORY", "[]")),
                    )
        except Exception as exc:
            log_worker_failure('diagnostic_workflow_selection', exc)
        time.sleep(60)
