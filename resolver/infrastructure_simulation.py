"""F111–F116: personalized sandbox, failure sims, strategy tournament, change impact, historical scenarios.

Simulation results are never physical acceptance evidence.
"""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, substantive_payload
import json
import re
import sqlite3
import time
from contextlib import closing

from .change_impact import change_impact, redundancy_enrollment

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

SANDBOX_RESOURCES = frozenset((
    "ccr2004",
    "crs328",
    "crs310",
    "zyxel_ap",
    "starlink",
    "teltonika",
    "dns1",
    "dns2",
    "nuc",
    "docker_monitoring",
    "qnap",
    "plex",
    "fibaro",
    "cloudflare",
    "malachov_remote",
))

NETWORK_FAILURES = frozenset((
    "starlink_unavailable",
    "teltonika_unavailable",
    "both_wan_unavailable",
    "ccr2004_unreachable",
    "crs328_failure",
    "crs310_uplink_failure",
    "zyxel_ap_failure",
    "vlan_isolation",
    "packet_loss",
    "high_latency",
    "partial_partition",
))

DNS_MON_FAILURES = frozenset((
    "dns1_unavailable",
    "dns2_unavailable",
    "both_dns_unavailable",
    "incorrect_forwarding",
    "expired_dns_certs",
    "prometheus_unavailable",
    "grafana_unavailable",
    "loki_unavailable",
    "alloy_unavailable",
    "complete_monitoring_outage",
))


def sandbox_model(resources, states=None):
    """F111: lightweight Bernolákovo/Malachov sandbox model."""
    if not isinstance(resources, list) or not resources or len(resources) > 64:
        raise ValueError("Invalid sandbox resources")
    if any(r not in SANDBOX_RESOURCES for r in resources):
        raise ValueError("Unsupported sandbox resource")
    states = states if isinstance(states, dict) else {}
    nodes = []
    for name in resources:
        state = states.get(name, "healthy")
        if state not in ("healthy", "degraded", "failed", "delayed"):
            raise ValueError("Invalid resource state")
        nodes.append({"resource": name, "state": state, "site": "malachov" if name == "malachov_remote" else "bernolakovo"})
    return {
        "nodes": nodes,
        "isolated_environment": True,
        "physical_acceptance_evidence": False,
        "authority": "none",
        "automatic_write": False,
    }


def simulate_network_failure(scenario, service_map):
    """F112: network failure simulation before recovery evaluation."""
    if scenario not in NETWORK_FAILURES:
        raise ValueError("Unsupported network failure scenario")
    if not isinstance(service_map, dict):
        raise ValueError("Invalid service map")
    impacted = []
    management_paths = []
    for service, deps in service_map.items():
        if not isinstance(service, str) or not _ID.fullmatch(service):
            raise ValueError("Invalid service id")
        if not isinstance(deps, list):
            raise ValueError("Invalid dependencies")
        hit = False
        if scenario in ("starlink_unavailable", "both_wan_unavailable") and "starlink" in deps:
            hit = True
        if scenario in ("teltonika_unavailable", "both_wan_unavailable") and "teltonika" in deps:
            hit = True
        if scenario == "ccr2004_unreachable" and "ccr2004" in deps:
            hit = True
        if scenario == "crs328_failure" and "crs328" in deps:
            hit = True
        if scenario == "crs310_uplink_failure" and "crs310" in deps:
            hit = True
        if scenario == "zyxel_ap_failure" and "zyxel_ap" in deps:
            hit = True
        if scenario in ("vlan_isolation", "partial_partition", "packet_loss", "high_latency"):
            hit = "network" in deps or any(d in deps for d in ("ccr2004", "crs328", "crs310"))
        if hit:
            impacted.append(service)
        else:
            management_paths.append(service)
    return {
        "scenario": scenario,
        "impacted_services": impacted,
        "remaining_management_paths": management_paths,
        "physical_acceptance_evidence": False,
        "authority": "none",
        "automatic_write": False,
    }


def simulate_dns_monitoring_failure(scenario, recovery_graph):
    """F113: DNS/monitoring failure sim — detect circular recovery dependencies."""
    if scenario not in DNS_MON_FAILURES:
        raise ValueError("Unsupported DNS/monitoring failure")
    if not isinstance(recovery_graph, dict):
        raise ValueError("Invalid recovery graph")
    # Detect cycles with DFS
    visiting, visited, cycles = set(), set(), []

    def dfs(node, stack):
        if node in visiting:
            cycles.append(stack[stack.index(node):] + [node])
            return
        if node in visited:
            return
        visiting.add(node)
        for nxt in recovery_graph.get(node, []):
            if not isinstance(nxt, str):
                raise ValueError("Invalid recovery edge")
            dfs(nxt, stack + [node])
        visiting.remove(node)
        visited.add(node)

    for node in list(recovery_graph):
        dfs(node, [])
    bootstrap = []
    if scenario in ("dns1_unavailable", "both_dns_unavailable"):
        bootstrap.append("dns2_or_emergency_resolver")
    if scenario in ("dns2_unavailable", "both_dns_unavailable"):
        bootstrap.append("dns1_or_emergency_resolver")
    if "monitoring" in scenario or scenario == "complete_monitoring_outage":
        bootstrap.append("independent_verification_outside_stack")
    return {
        "scenario": scenario,
        "bootstrap_recovery": bootstrap,
        "circular_dependencies": cycles,
        "independent_verification_required": True,
        "physical_acceptance_evidence": False,
        "authority": "none",
        "automatic_write": False,
    }


def tournament_rank_strategies(strategies):
    """F114: deterministic scoring of candidate recovery strategies on identical sims."""
    if not isinstance(strategies, list) or not 2 <= len(strategies) <= 32:
        raise ValueError("Need at least two strategies")
    scored = []
    for s in strategies:
        required = {"strategy_id", "success", "operations", "time_to_recovery", "availability_impact", "risk", "permissions", "ai_cost", "unnecessary_modifications"}
        if not isinstance(s, dict) or not required.issubset(s):
            raise ValueError("Invalid strategy")
        sid = s["strategy_id"]
        if not isinstance(sid, str) or not _ID.fullmatch(sid):
            raise ValueError("Invalid strategy_id")
        if s["success"] is not True and s["success"] is not False:
            raise ValueError("Invalid success")
        for key in ("operations", "time_to_recovery", "availability_impact", "risk", "ai_cost", "unnecessary_modifications"):
            if type(s[key]) not in (int, float) or s[key] < 0:
                raise ValueError("Invalid numeric field")
        if not isinstance(s["permissions"], list):
            raise ValueError("Invalid permissions")
        # Lower is better except success bonus
        score = (
            (0 if s["success"] else 1000)
            + s["operations"] * 10
            + s["time_to_recovery"]
            + s["availability_impact"] * 20
            + s["risk"] * 50
            + s["ai_cost"] * 5
            + s["unnecessary_modifications"] * 30
            + len(s["permissions"]) * 5
        )
        scored.append({
            "strategy_id": sid,
            "score": score,
            "success": s["success"],
            "still_requires_real_policy_and_acceptance": True,
        })
    scored.sort(key=lambda r: (r["score"], r["strategy_id"]))
    return {
        "ranking": scored,
        "winner": scored[0]["strategy_id"] if scored else None,
        "physical_acceptance_evidence": False,
        "authority": "none",
        "automatic_write": False,
    }


def simulate_change_impact(target, scope, dependencies, critical, management, groups=None):
    """F115: sandbox change impact — block planning when deps cannot be evaluated."""
    groups = groups or {}
    try:
        redundancy_enrollment(dependencies, groups)
        base = change_impact(target, dependencies, critical, management, scope)
    except (ValueError, TypeError) as exc:
        return {
            "blocked": True,
            "reason": "dependencies_unevaluable",
            "detail": type(exc).__name__,
            "physical_acceptance_evidence": False,
            "authority": "none",
            "automatic_write": False,
        }
    domains = {
        "internet": any(d in base.get("affected", []) for d in ("starlink", "teltonika", "ccr2004")),
        "management": any(d in set(management) for d in base.get("affected", [])),
        "dns": any(d.startswith("dns") for d in base.get("affected", [])),
        "monitoring": any(d in base.get("affected", []) for d in ("prometheus", "grafana", "loki", "alloy", "docker_monitoring")),
        "smarthome": "fibaro" in base.get("affected", []),
        "plex": "plex" in base.get("affected", []) or "qnap" in base.get("affected", []),
        "remote": "malachov_remote" in base.get("affected", []),
    }
    return {
        **base,
        "domain_effects": domains,
        "blocked": False,
        "physical_acceptance_evidence": False,
        "simulation_only": True,
        "authority": "none",
        "automatic_write": False,
    }


def generate_incident_scenario(incident, include_private=False):
    """F116: sanitized historical incident → reproducible regression scenario."""
    if include_private is True:
        raise ValueError("Private household data must not be included")
    if not isinstance(incident, dict):
        raise ValueError("Invalid incident")
    required = ("incident_id", "initial_state", "fault_sequence", "expected_observations")
    if any(k not in incident for k in required):
        raise ValueError("Incomplete incident")
    iid = incident["incident_id"]
    if not isinstance(iid, str) or not _ID.fullmatch(iid):
        raise ValueError("Invalid incident_id")
    # Strip credential-like keys
    def sanitize(value):
        if isinstance(value, dict):
            return {k: sanitize(v) for k, v in value.items() if k.lower() not in ("password", "token", "secret", "credential", "private_key")}
        if isinstance(value, list):
            return [sanitize(v) for v in value]
        return value

    return {
        "incident_id": iid,
        "initial_state": sanitize(incident["initial_state"]),
        "fault_sequence": sanitize(incident["fault_sequence"]),
        "expected_observations": sanitize(incident["expected_observations"]),
        "recovery_prerequisites": sanitize(incident.get("recovery_prerequisites") or []),
        "safety_invariants": sanitize(incident.get("safety_invariants") or []),
        "verification_requirements": sanitize(incident.get("verification_requirements") or []),
        "contains_credentials": False,
        "contains_private_household_data": False,
        "physical_acceptance_evidence": False,
        "authority": "none",
        "automatic_write": False,
    }


def infrastructure_simulation_collect(database, payload, now=None):
    now = time.time() if now is None else now
    if not isinstance(payload, dict):
        raise ValueError("Invalid simulation payload")
    result = {
        "sandbox": payload.get("sandbox"),
        "network": payload.get("network"),
        "dns_monitoring": payload.get("dns_monitoring"),
        "tournament": payload.get("tournament"),
        "change_impact": payload.get("change_impact"),
        "historical": payload.get("historical"),
        "physical_acceptance_evidence": False,
        "authority": "none",
        "automatic_write": False,
    }
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS infrastructure_simulation_latest (scope TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed,result FROM infrastructure_simulation_latest WHERE scope=?", ("global",)).fetchone()
        if prior and prior[0] >= now:
            try:
                return json.loads(prior[1])
            except (TypeError, ValueError, json.JSONDecodeError):
                return {"authority": "none", "physical_acceptance_evidence": False, "automatic_write": False, "status": "unavailable"}
        db.execute("INSERT OR REPLACE INTO infrastructure_simulation_latest VALUES (?,?,?)", ("global", now, json.dumps(result)))
    return result


def infrastructure_simulation_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='infrastructure_simulation_latest'").fetchone():
            return {"authority": "none", "physical_acceptance_evidence": False, "automatic_write": False}
        row = db.execute("SELECT observed,result FROM infrastructure_simulation_latest WHERE scope=? LIMIT 1", ("global",)).fetchone()
    if not row:
        return {"authority": "none", "physical_acceptance_evidence": False, "automatic_write": False}
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 1800:
        value["status"] = "stale"
    value["authority"] = "none"
    value["physical_acceptance_evidence"] = False
    value["automatic_write"] = False
    value["observed"] = stamp
    return value


def infrastructure_simulation_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_INFRASTRUCTURE_SIMULATION_ENABLED") == "1":
                payload = live_payload_or_skip(
                    "INFRAOPS_INFRASTRUCTURE_SIMULATION_TEST_INJECT",
                    "INFRAOPS_INFRASTRUCTURE_SIMULATION_PAYLOAD",
                    "{}",
                )
                if substantive_payload(payload):
                    infrastructure_simulation_collect(DB, payload)
        except Exception as exc:
            log_worker_failure('infrastructure_simulation', exc)
        time.sleep(120)
