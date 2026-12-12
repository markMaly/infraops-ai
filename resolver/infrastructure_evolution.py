"""F104: long-term infrastructure evolution planner — no invented specs or purchase prices."""
from .worker_diagnostics import log_worker_failure
import json
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
UPGRADE_AREAS = frozenset((
    "mikrotik_capacity",
    "zyxel_coverage",
    "wan_redundancy",
    "dns_resilience",
    "raspberry_pi_reliability",
    "qnap_capacity",
    "nuc_availability",
    "ups_power",
    "local_ai_hardware",
    "cross_site_recovery",
))


def infrastructure_evolution_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 32:
        raise ValueError("Invalid evolution enrollment")
    result, seen = [], set()
    for entry in entries:
        required = {"area", "limitation"}
        if not isinstance(entry, dict) or not required.issubset(entry) or set(entry) - required - {"inventory_evidence"}:
            raise ValueError("Invalid evolution area")
        area, limitation = entry["area"], entry["limitation"]
        if area not in UPGRADE_AREAS or area in seen:
            raise ValueError("Unsupported or duplicate area")
        if not isinstance(limitation, str) or not 1 <= len(limitation) <= 256:
            raise ValueError("Invalid limitation")
        evidence = entry.get("inventory_evidence")
        if evidence is not None and not isinstance(evidence, dict):
            raise ValueError("Invalid inventory_evidence")
        seen.add(area)
        result.append({"area": area, "limitation": limitation, "inventory_evidence": evidence or {}})
    return result


def plan_evolution(enrollment, alternatives):
    areas = infrastructure_evolution_enrollment(enrollment)
    if not isinstance(alternatives, list) or len(alternatives) > 64:
        raise ValueError("Invalid alternatives")
    area_index = {a["area"]: a for a in areas}
    plans = []
    for alt in alternatives:
        required = {"area", "title", "expected_benefit", "dependencies", "operational_risk", "installation_requirements", "recovery_impact"}
        if not isinstance(alt, dict) or not required.issubset(alt) or set(alt) - required - {"estimated_cost", "cost_evidence"}:
            raise ValueError("Invalid alternative")
        area = alt["area"]
        if area not in area_index:
            continue
        title = alt["title"]
        if not isinstance(title, str) or not 1 <= len(title) <= 128:
            raise ValueError("Invalid title")
        for field in ("expected_benefit", "operational_risk", "installation_requirements", "recovery_impact"):
            if not isinstance(alt[field], str) or not 1 <= len(alt[field]) <= 256:
                raise ValueError("Invalid " + field)
        deps = alt["dependencies"]
        if not isinstance(deps, list) or len(deps) > 16 or any(not isinstance(d, str) or not _ID.fullmatch(d) for d in deps):
            raise ValueError("Invalid dependencies")
        cost = None
        if "estimated_cost" in alt:
            # Only accept cost when current evidence is provided — never invent prices.
            if not isinstance(alt.get("cost_evidence"), dict) or not alt["cost_evidence"].get("source"):
                raise ValueError("Cost requires current evidence source")
            if type(alt["estimated_cost"]) not in (int, float) or alt["estimated_cost"] < 0:
                raise ValueError("Invalid estimated_cost")
            cost = {"amount": alt["estimated_cost"], "evidence": alt["cost_evidence"], "invented": False}
        plans.append({
            "area": area,
            "limitation": area_index[area]["limitation"],
            "title": title,
            "expected_benefit": alt["expected_benefit"],
            "dependencies": deps,
            "estimated_cost": cost,
            "operational_risk": alt["operational_risk"],
            "installation_requirements": alt["installation_requirements"],
            "recovery_impact": alt["recovery_impact"],
            "hardware_specs_invented": False,
            "purchase_prices_invented": False,
            "authority": "none",
        })
    return {
        "plans": plans,
        "hardware_specs_invented": False,
        "purchase_prices_invented": False,
        "authority": "none",
    }


def infrastructure_evolution_collect(database, enrollment, alternatives, now=None):
    now = time.time() if now is None else now
    result = plan_evolution(enrollment, alternatives)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS infrastructure_evolution_latest (scope TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed FROM infrastructure_evolution_latest WHERE scope=?", ("planner",)).fetchone()
        if prior and prior[0] >= now:
            return
        db.execute(
            "INSERT OR REPLACE INTO infrastructure_evolution_latest VALUES (?,?,?)",
            ("planner", now, json.dumps(result)),
        )


def infrastructure_evolution_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='infrastructure_evolution_latest'"
        ).fetchone():
            return {"plans": [], "authority": "none", "hardware_specs_invented": False, "purchase_prices_invented": False}
        row = db.execute(
            "SELECT observed,result FROM infrastructure_evolution_latest WHERE scope=? LIMIT 1", ("planner",)
        ).fetchone()
    if not row:
        return {"plans": [], "authority": "none", "hardware_specs_invented": False, "purchase_prices_invented": False}
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 604800:
        value["status"] = "stale"
    value["authority"] = "none"
    value["hardware_specs_invented"] = False
    value["purchase_prices_invented"] = False
    value["observed"] = stamp
    return value


def infrastructure_evolution_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_INFRASTRUCTURE_EVOLUTION_ENABLED") == "1":
                infrastructure_evolution_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_INFRASTRUCTURE_EVOLUTION_ENROLLMENT", "[]")),
                    json.loads(os.environ.get("INFRAOPS_INFRASTRUCTURE_EVOLUTION_ALTERNATIVES", "[]")),
                )
        except Exception as exc:
            log_worker_failure('infrastructure_evolution', exc)
        time.sleep(3600)
