"""F105–F110: deterministic runbooks, adaptive depth, packet path, DNS chain, conflicts, replay.

AI-generated runbooks require explicit promotion. Replay never re-executes physical operations.
"""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, substantive_payload
import json
import re
import sqlite3
import time
from contextlib import closing

from .connectivity_investigation import PATH_STAGES, investigate_path
from .diagnostic_workflow_selection import RUNBOOKS
from .incident_evidence_confidence import classify_observation
from .troubleshooting import DIAGNOSTIC_CHECKS, investigation_plan

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

DEPTH_LEVELS = (
    "quick_health_check",
    "standard_diagnosis",
    "deep_infrastructure_investigation",
    "cross_domain_investigation",
    "operator_assisted_investigation",
)

RUNBOOK_STATUSES = frozenset(("draft", "reviewed", "tested", "promoted"))


def compile_runbook(spec):
    """F105: convert validated diagnostic workflow into deterministic runbook metadata."""
    if not isinstance(spec, dict):
        raise ValueError("Invalid runbook spec")
    required = {
        "runbook_id",
        "symptoms",
        "resources",
        "required_observations",
        "preconditions",
        "decision_branches",
        "expected_results",
        "failure_handling",
        "escalation_conditions",
        "status",
    }
    if not required.issubset(spec):
        raise ValueError("Incomplete runbook")
    rid = spec["runbook_id"]
    if not isinstance(rid, str) or not _ID.fullmatch(rid):
        raise ValueError("Invalid runbook_id")
    status = spec["status"]
    if status not in RUNBOOK_STATUSES:
        raise ValueError("Invalid runbook status")
    for key in ("symptoms", "resources", "required_observations", "preconditions", "expected_results", "failure_handling", "escalation_conditions"):
        value = spec[key]
        if not isinstance(value, list) or not value or len(value) > 32 or any(not isinstance(x, str) or not 1 <= len(x) <= 128 for x in value):
            raise ValueError("Invalid runbook field: " + key)
    branches = spec["decision_branches"]
    if not isinstance(branches, list) or not branches or len(branches) > 32:
        raise ValueError("Invalid decision_branches")
    for branch in branches:
        if not isinstance(branch, dict) or set(branch) != {"when", "then"}:
            raise ValueError("Invalid decision branch")
        if any(not isinstance(branch[k], str) or not 1 <= len(branch[k]) <= 128 for k in ("when", "then")):
            raise ValueError("Invalid decision branch text")
    autonomous = status == "promoted"
    return {
        "runbook_id": rid,
        "symptoms": list(spec["symptoms"]),
        "resources": list(spec["resources"]),
        "required_observations": list(spec["required_observations"]),
        "preconditions": list(spec["preconditions"]),
        "decision_branches": list(branches),
        "expected_results": list(spec["expected_results"]),
        "failure_handling": list(spec["failure_handling"]),
        "escalation_conditions": list(spec["escalation_conditions"]),
        "status": status,
        "llm_required": False if autonomous else True,
        "autonomous_use": autonomous,
        "authority": "none",
        "automatic_write": False,
    }


def select_diagnostic_depth(context):
    """F106: increase depth only when evidence/uncertainty require it."""
    if not isinstance(context, dict):
        raise ValueError("Invalid depth context")
    severity = context.get("severity", "normal")
    uncertainty = context.get("uncertainty", 0.0)
    time_budget = context.get("time_budget_seconds", 300)
    ai_cost = context.get("ai_cost_budget", 1.0)
    healthy_repeated = context.get("healthy_device_requery") is True
    if severity not in ("critical", "high", "normal", "low"):
        raise ValueError("Invalid severity")
    if type(uncertainty) not in (int, float) or not 0 <= uncertainty <= 1:
        raise ValueError("Invalid uncertainty")
    if type(time_budget) not in (int, float) or not 0 < time_budget <= 86400:
        raise ValueError("Invalid time budget")
    if type(ai_cost) not in (int, float) or not 0 <= ai_cost <= 100:
        raise ValueError("Invalid ai cost")
    if healthy_repeated:
        return {
            "depth": "quick_health_check",
            "reason": "prevent_repeated_healthy_queries",
            "authority": "none",
            "automatic_write": False,
        }
    if severity == "critical" and uncertainty >= 0.7 and time_budget >= 600:
        depth = "operator_assisted_investigation"
    elif uncertainty >= 0.6 and time_budget >= 300:
        depth = "cross_domain_investigation" if context.get("cross_domain") is True else "deep_infrastructure_investigation"
    elif uncertainty >= 0.3:
        depth = "standard_diagnosis"
    else:
        depth = "quick_health_check"
    if ai_cost < 0.2 and depth in DEPTH_LEVELS[2:]:
        depth = "standard_diagnosis"
    remaining = list(DIAGNOSTIC_CHECKS)
    plan = investigation_plan(context.get("observations") or [], remaining, tool_budget=min(8, int(time_budget // 30)), cost_budget=ai_cost)
    return {
        "depth": depth,
        "next_check": plan.get("next_check"),
        "reason": "evidence_driven",
        "authority": "none",
        "automatic_write": False,
    }


def reconstruct_packet_path(spec, evidence_pack):
    """F107: reconstruct probable packet path; distinguish inferred vs confirmed."""
    if not isinstance(spec, dict) or "client_ip" not in spec:
        raise ValueError("Invalid path spec")
    instance = spec.get("instance") or "path_probe"
    if not isinstance(instance, str) or not _ID.fullmatch(instance):
        raise ValueError("Invalid path instance")
    base = investigate_path(
        {
            "instance": instance,
            "client_ip": spec["client_ip"],
            "expected_dns": spec.get("expected_dns", "either"),
            "expected_wan": spec.get("expected_wan", "starlink"),
        },
        evidence_pack if isinstance(evidence_pack, dict) else {},
    )
    segments = []
    for stage in base.get("stages") or []:
        status = stage.get("status")
        confidence = "confirmed" if status in ("ok", "failed", "degraded") and stage.get("evidence") else "inferred"
        if status == "unknown":
            confidence = "inferred"
        segments.append({
            "stage": stage.get("stage"),
            "status": status,
            "confidence": confidence,
            "evidence": stage.get("evidence") or {},
            "hypothesis": stage.get("hypothesis"),
            "packet_capture": False,
        })
    failing = next((s for s in segments if s["status"] in ("failed", "degraded")), None)
    return {
        "path": segments,
        "first_failing_segment": failing["stage"] if failing else None,
        "confirmed_count": sum(1 for s in segments if s["confidence"] == "confirmed"),
        "inferred_count": sum(1 for s in segments if s["confidence"] == "inferred"),
        "unrestricted_packet_capture": False,
        "authority": "none",
        "automatic_write": False,
    }


def investigate_dns_chain(evidence):
    """F108: Technitium DNS1/DNS2 chain — bounded synthetic queries only."""
    if not isinstance(evidence, dict):
        raise ValueError("Invalid DNS evidence")
    stages = []
    for name in (
        "client_resolver",
        "dns1_availability",
        "dns2_availability",
        "cache",
        "forwarding",
        "recursive",
        "dnssec",
        "doh",
        "dot",
        "certificate_validity",
        "public_authoritative",
    ):
        item = evidence.get(name) if isinstance(evidence.get(name), dict) else {}
        status = item.get("status", "unknown")
        if status not in ("ok", "failed", "degraded", "unknown", "not_configured"):
            status = "unknown"
        stages.append({"stage": name, "status": status, "evidence": {k: item[k] for k in item if k != "query_history"}})
    dns1 = next((s for s in stages if s["stage"] == "dns1_availability"), {})
    dns2 = next((s for s in stages if s["stage"] == "dns2_availability"), {})
    auth = next((s for s in stages if s["stage"] == "public_authoritative"), {})
    upstream = next((s for s in stages if s["stage"] == "recursive"), {})
    if dns1.get("status") == "failed" and dns2.get("status") == "failed":
        origin = "local_dns_redundancy_lost"
    elif auth.get("status") == "failed" and dns1.get("status") == "ok":
        origin = "authoritative_or_public_dns"
    elif upstream.get("status") == "failed" and dns1.get("status") == "ok":
        origin = "upstream_connectivity"
    elif dns1.get("status") == "failed" or dns2.get("status") == "failed":
        origin = "partial_local_dns_failure"
    else:
        origin = "unknown_or_healthy"
    return {
        "stages": stages,
        "failure_origin": origin,
        "retains_household_browsing_history": False,
        "bounded_synthetic_queries": True,
        "authority": "none",
        "automatic_write": False,
    }


def resolve_evidence_conflicts(observations, now=None):
    """F109: preserve contradictions; never silently replace with optimistic result."""
    now = time.time() if now is None else now
    if not isinstance(observations, list) or not 2 <= len(observations) <= 64:
        raise ValueError("Need at least two observations")
    classified = []
    for obs in observations:
        row = classify_observation(obs, now)
        row["source"] = obs.get("source") if isinstance(obs, dict) else None
        row["claim"] = obs.get("claim") if isinstance(obs, dict) else None
        row["reliability"] = obs.get("reliability") if isinstance(obs, dict) and obs.get("reliability") in ("high", "medium", "low") else "unknown"
        row["independent"] = obs.get("independent") is True if isinstance(obs, dict) else False
        classified.append(row)
    claims = {}
    for row in classified:
        claim = row.get("claim")
        if not isinstance(claim, str):
            continue
        claims.setdefault(claim, []).append(row)
    conflicts = []
    for claim, rows in claims.items():
        statuses = {r.get("class") for r in rows}
        if "contradictory" in statuses or len({(r.get("source"), r.get("class")) for r in rows}) > 1 and any(r.get("class") in ("independently_verified", "direct_device_observation") for r in rows) and any(r.get("class") in ("inferred", "stale", "unknown") for r in rows):
            conflicts.append({"claim": claim, "observations": rows})
        positives = [r for r in rows if r.get("class") in ("independently_verified", "direct_device_observation") and (isinstance(r.get("source"), str))]
        negatives = [r for r in rows if isinstance(r.get("claim"), str) and "fail" in str(r.get("class"))]
        # Explicit optimistic vs failing pairs
        values = set()
        for obs in observations:
            if isinstance(obs, dict) and obs.get("claim") == claim and "value" in obs:
                values.add(obs.get("value"))
        if len(values) > 1:
            conflicts.append({"claim": claim, "values": sorted(str(v) for v in values), "observations": rows})
    # Dedupe by claim
    unique = {}
    for c in conflicts:
        unique[c["claim"]] = c
    return {
        "conflicts": list(unique.values()),
        "preserved_all_evidence": True,
        "optimistic_replacement": False,
        "needs_additional_observation": bool(unique),
        "authority": "none",
        "automatic_write": False,
    }


def replay_diagnostic_evidence(snapshot, current_state=None):
    """F110: observational replay of prior incident evidence — never re-executes physical ops."""
    if not isinstance(snapshot, dict):
        raise ValueError("Invalid replay snapshot")
    required = ("incident_id", "topology", "service_status", "metrics", "alerts", "device_observations", "model_recommendations", "policies", "operator_decisions", "diagnostic_path")
    missing = [k for k in required if k not in snapshot]
    if missing:
        raise ValueError("Incomplete replay snapshot")
    current_state = current_state if isinstance(current_state, dict) else {}
    comparison = {}
    for key in ("topology", "service_status", "metrics", "alerts"):
        comparison[key] = {
            "historical": snapshot.get(key),
            "current": current_state.get(key),
            "changed": snapshot.get(key) != current_state.get(key) if key in current_state else None,
        }
    return {
        "incident_id": snapshot["incident_id"],
        "reconstructed": {k: snapshot[k] for k in required},
        "path_explanation": snapshot.get("diagnostic_path"),
        "comparison": comparison,
        "reexecutes_physical_operations": False,
        "observational_only": True,
        "authority": "none",
        "automatic_write": False,
    }


def advanced_diagnostics_collect(database, payload, now=None):
    now = time.time() if now is None else now
    if not isinstance(payload, dict):
        raise ValueError("Invalid diagnostics payload")
    result = {
        "runbook": payload.get("runbook"),
        "depth": payload.get("depth"),
        "packet_path": payload.get("packet_path"),
        "dns_chain": payload.get("dns_chain"),
        "conflicts": payload.get("conflicts"),
        "replay": payload.get("replay"),
        "authority": "none",
        "automatic_write": False,
    }
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS advanced_diagnostics_latest (scope TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed,result FROM advanced_diagnostics_latest WHERE scope=?", ("global",)).fetchone()
        if prior and prior[0] >= now:
            try:
                return json.loads(prior[1])
            except (TypeError, ValueError, json.JSONDecodeError):
                return {"authority": "none", "automatic_write": False, "reexecutes_physical_operations": False, "status": "unavailable"}
        db.execute("INSERT OR REPLACE INTO advanced_diagnostics_latest VALUES (?,?,?)", ("global", now, json.dumps(result)))
    return result


def advanced_diagnostics_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='advanced_diagnostics_latest'").fetchone():
            return {"authority": "none", "automatic_write": False, "reexecutes_physical_operations": False}
        row = db.execute("SELECT observed,result FROM advanced_diagnostics_latest WHERE scope=? LIMIT 1", ("global",)).fetchone()
    if not row:
        return {"authority": "none", "automatic_write": False, "reexecutes_physical_operations": False}
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 1800:
        value["status"] = "stale"
    value["authority"] = "none"
    value["automatic_write"] = False
    value["reexecutes_physical_operations"] = False
    value["observed"] = stamp
    return value


def advanced_diagnostics_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_ADVANCED_DIAGNOSTICS_ENABLED") == "1":
                payload = live_payload_or_skip(
                    "INFRAOPS_ADVANCED_DIAGNOSTICS_TEST_INJECT",
                    "INFRAOPS_ADVANCED_DIAGNOSTICS_PAYLOAD",
                    "{}",
                )
                if substantive_payload(payload):
                    advanced_diagnostics_collect(DB, payload)
        except Exception as exc:
            log_worker_failure('advanced_diagnostics', exc)
        time.sleep(120)
