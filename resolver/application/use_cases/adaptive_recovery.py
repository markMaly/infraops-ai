"""Adaptive recovery use cases for diagnosis and pre-dispatch."""
import json
import sqlite3
from contextlib import closing

from resolver.application.services.recovery_settings import adaptive_recovery_config, adaptive_recovery_mode
from resolver.domain.contracts.observation_clock import observation_time
from resolver.domain.recovery.decisions import _stable_first_attempts, adaptive_evidence_freshness, adaptive_recovery_decide, adaptive_slovak_explanation
from resolver.domain.dependencies.evaluation import dependency_edge_gates_recovery
from resolver.domain.recovery.identity import adaptive_identity_from_case, adaptive_legacy_recovery_identity
from resolver.application.ports.recovery_memory import (
    recovery_port_cooldown_get,
    recovery_port_failed_attempt_lookup,
    recovery_port_memory_lookup,
    recovery_port_open_database,
    recovery_port_persist_decision,
    recovery_port_runtime_restrictions,
    recovery_port_latest_feedback,
    recovery_port_diagnostic_plan,
)
from resolver.application.ports.dependency_graph import (
    dependency_port_graph_load,
    dependency_port_health_snapshot,
    dependency_port_impact,
    dependency_port_unified_decision,
    dependency_ports_ready,
)

def adaptive_runtime_context_from_case(case, target, settings, correlations, database, now=None):
    stamp = observation_time(now)
    identity = adaptive_identity_from_case(case, target)
    site = identity["site"]
    device = identity["device"]
    service = identity["service"]
    action_id = identity["action_id"]
    revision = identity["enrollment_digest"]
    target_hash = identity["target_hash"]
    mode = adaptive_recovery_mode(site)
    lookup = recovery_port_memory_lookup(database, site=site, device=device, fingerprint=case.get("fingerprint"), enrollment_digest=revision, now=stamp, service=service)
    failed = recovery_port_failed_attempt_lookup(database, case.get("fingerprint"), action_id, target_hash, revision, stamp)
    legacy = adaptive_legacy_recovery_identity(site, identity["kind"] if identity["kind"] != "ubuntu" else ("service" if (target or {}).get("kind") == "ubuntu" else identity["kind"]), device)
    # Historical ubuntu records used kind service in the digest.
    legacy_candidates = [legacy, adaptive_legacy_recovery_identity(site, "service", device), adaptive_legacy_recovery_identity(site, identity["kind"], device)]
    legacy_match = None
    if failed.get("state") == "EMPTY":
        for candidate in legacy_candidates:
            prior = recovery_port_failed_attempt_lookup(database, case.get("fingerprint"), action_id, candidate["target_hash"], candidate["enrollment_digest"], stamp)
            if prior.get("blocked") and prior.get("state") == "VERIFIED_FAILURE":
                failed = {**prior, "legacy_identity": True, "reason": prior.get("reason") or "legacy_identity"}
                legacy_match = candidate
                break
    if lookup.get("status") == "EMPTY":
        for candidate in legacy_candidates:
            prior_memory = recovery_port_memory_lookup(database, site=site, device=device, fingerprint=case.get("fingerprint"), enrollment_digest=candidate["enrollment_digest"], now=stamp, service=device)
            if prior_memory.get("exact"):
                lookup = {**prior_memory, "legacy_identity": True}
                break
    cooldown = recovery_port_cooldown_get(database, site, device, case.get("fingerprint"), action_id, revision, stamp)
    if not cooldown.get("active"):
        for candidate in legacy_candidates:
            prior_cool = recovery_port_cooldown_get(database, site, device, case.get("fingerprint"), action_id, candidate["enrollment_digest"], stamp)
            if prior_cool.get("active"):
                cooldown = {**prior_cool, "legacy_identity": True}
                break
    stable = _stable_first_attempts(lookup.get("exact") or [])
    restrictions = recovery_port_runtime_restrictions(database, case, stamp)
    sample = None
    if isinstance(case, dict):
        sample = case.get("evidence") if isinstance(case.get("evidence"), dict) else None
        if sample is None and case.get("sample_time") is not None:
            sample = {"sample_time": case.get("sample_time"), "generation": case.get("generation")}
    freshness = adaptive_evidence_freshness(case, sample, stamp, enrollment_revision=identity["enrollment_revision"], settings=adaptive_recovery_config())
    correlations = correlations if isinstance(correlations, list) else []
    return {
        "mode": mode,
        "site": site,
        "device": device,
        "service": service,
        "kind": identity["kind"],
        "action_id": action_id,
        "enrollment_digest": revision,
        "enrollment_revision": identity["enrollment_revision"],
        "target_hash": target_hash,
        "target_identity": identity["target_identity"],
        "emergency_stop": None if not isinstance(settings, dict) else settings.get("emergency_stop"),
        "policy_denied": isinstance(settings, dict) and settings.get("auto_mode") not in ("safe", "full"),
        "stale_generation": restrictions["stale_generation"] or "incident_not_active" in restrictions["reasons"],
        "pending_dispatch": restrictions["pending_dispatch"],
        "quarantine": restrictions["quarantine"],
        "restriction_reasons": restrictions["reasons"],
        "memory_status": "MEMORY_UNAVAILABLE" if lookup.get("status") == "MEMORY_UNAVAILABLE" or failed.get("state") == "MEMORY_UNAVAILABLE" else "OK",
        "missing_identity": not device or device == "unknown",
        "failed_attempt_blocked": failed.get("blocked") is True and failed.get("state") != "EMPTY",
        "failed_reason": failed.get("reason") or failed.get("state"),
        "legacy_identity": legacy_match,
        "cooldown": cooldown,
        "stable_verified_count": stable,
        "existing_fast_path_ok": True,
        "evidence_fresh": freshness.get("fresh") is True,
        "evidence_state": freshness.get("state"),
        "evidence_reason": freshness.get("reason"),
        "missing_evidence": freshness.get("state") == "CONFLICTING",
        "upstream_unhealthy": bool(correlations),
        "previous_incidents": [{"incident": item["incident"], "generation": item["generation"], "outcome_state": item["outcome_state"]} for item in (lookup.get("exact") or [])[:5]],
        "operator_feedback": recovery_port_latest_feedback(database, case.get("fingerprint"), site, device),
        "lookup": lookup,
        "failed": failed,
        "correlations": correlations,
    }

def adaptive_current_correlations(database, case):
    loader = globals().get("resolver_correlations")
    if callable(loader):
        try:
            mapped = loader() or {}
            if isinstance(mapped, dict) and case and case.get("id") in mapped:
                return list(mapped.get(case.get("id")) or [])
        except Exception:
            return [{"reason": "correlations_unreadable"}]
    try:
        with closing(recovery_port_open_database(database)) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='resolver_correlations'").fetchone():
                return []
            rows = db.execute("SELECT payload FROM resolver_correlations WHERE incident=?", ((case or {}).get("id"),)).fetchall()
            return [json.loads(row[0]) if isinstance(row[0], str) else row[0] for row in rows]
    except (sqlite3.Error, TypeError, ValueError):
        return [{"reason": "correlations_unreadable"}]

def adaptive_collect_diagnostics(database, case, target, now=None):
    """Read-only diagnostic observations from stored health. Missing evidence stays unknown."""
    stamp = observation_time(now)
    identity = adaptive_identity_from_case(case, target)
    observations = []
    try:
        snapshot = dependency_port_health_snapshot(database, stamp)
    except Exception:
        snapshot = {"records": [], "status": "MONITORING_UNAVAILABLE"}
    records = {row.get("asset"): row for row in snapshot.get("records") or [] if isinstance(row, dict)}
    host = records.get(identity.get("device"))
    observations.append({
        "check": "host_health",
        "status": (host or {}).get("status") or "UNKNOWN",
        "asset": identity.get("device"),
        "reason": None if host else "host_health_missing",
    })
    storage = [row for row in records.values() if row.get("source") == "nas_health" or row.get("source") == "qnap_health"]
    if not storage:
        observations.append({"check": "storage_health", "status": "UNKNOWN", "reason": "storage_health_missing"})
    else:
        failed = [row for row in storage if row.get("status") in ("FAILED", "UNREACHABLE", "DEGRADED")]
        observations.append({
            "check": "storage_health",
            "status": "FAILED" if failed else storage[0].get("status") or "UNKNOWN",
            "asset": (failed or storage)[0].get("asset"),
            "reason": "storage_unavailable" if failed else None,
        })
    observations.append({"check": "memory_health", "status": "UNKNOWN", "reason": "memory_monitor_absent"})
    observations.append(_diagnostic_docker(database, identity))
    observations.append(_diagnostic_network(database, records))
    reevaluation = adaptive_dependency_reevaluation(database, case, target, stamp)
    observations.append({
        "check": "dependency_health",
        "status": "FAILED" if reevaluation.get("upstream_unhealthy") else "UNKNOWN" if reevaluation.get("state") == "UNKNOWN" else "HEALTHY",
        "reason": reevaluation.get("reason"),
    })
    app = records.get(identity.get("service")) or records.get(identity.get("device"))
    observations.append({
        "check": "application_health",
        "status": (app or {}).get("status") or "UNKNOWN",
        "reason": None if app else "application_health_missing",
    })
    return observations


def _diagnostic_docker(database, identity):
    service = identity.get("service") or identity.get("device")
    try:
        with closing(recovery_port_open_database(database)) as db:
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='watchdog_state'").fetchone():
                return {"check": "docker_health", "status": "UNKNOWN", "reason": "docker_monitor_absent", "asset": service}
            row = db.execute("SELECT failed,observed FROM watchdog_state WHERE service=?", (service,)).fetchone()
    except sqlite3.Error:
        return {"check": "docker_health", "status": "UNKNOWN", "reason": "docker_monitor_unavailable", "asset": service}
    if not row:
        return {"check": "docker_health", "status": "UNKNOWN", "reason": "docker_health_missing", "asset": service}
    failed = int(row[0] or 0) > 0
    return {"check": "docker_health", "status": "FAILED" if failed else "HEALTHY", "asset": service, "reason": "container_failed" if failed else None, "sample_time": row[1]}


def _diagnostic_network(database, records):
    network = [row for row in (records or {}).values() if row.get("source") in ("wan_health", "mikrotik_router_health")]
    if not network:
        try:
            with closing(recovery_port_open_database(database)) as db:
                present = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        except sqlite3.Error:
            return {"check": "network_health", "status": "UNKNOWN", "reason": "network_monitor_unavailable"}
        if "wan_health" not in present and "mikrotik_router_health_latest" not in present:
            return {"check": "network_health", "status": "UNKNOWN", "reason": "network_monitor_absent"}
        return {"check": "network_health", "status": "UNKNOWN", "reason": "network_health_missing"}
    failed = [row for row in network if row.get("status") in ("FAILED", "UNREACHABLE", "DEGRADED", "STALE")]
    stale = [row for row in network if row.get("status") in ("STALE", "UNKNOWN")]
    if failed:
        return {"check": "network_health", "status": "FAILED", "asset": failed[0].get("asset"), "reason": "network_unavailable"}
    if stale and not any(row.get("status") == "HEALTHY" for row in network):
        return {"check": "network_health", "status": stale[0].get("status") or "UNKNOWN", "asset": stale[0].get("asset"), "reason": "network_health_uncertain"}
    return {"check": "network_health", "status": "HEALTHY", "asset": network[0].get("asset")}


def adaptive_dependency_reevaluation(database, case, target, now=None):
    stamp = observation_time(now)
    identity = adaptive_identity_from_case(case, target)
    ready = dependency_ports_ready()
    if not ready.get("ready"):
        return {"state": "UNKNOWN", "upstream_unhealthy": False, "reason": "dependency_ports_missing", "missing_ports": ready.get("missing"), "graph_revision": None}
    try:
        graph = dependency_port_graph_load(database, stamp)
        snapshot = dependency_port_health_snapshot(database, stamp)
    except Exception:
        return {"state": "UNKNOWN", "upstream_unhealthy": False, "reason": "dependency_graph_unreadable", "graph_revision": None}
    if not graph or graph.get("status") == "MEMORY_UNAVAILABLE" or not graph.get("nodes"):
        return {"state": "UNKNOWN", "upstream_unhealthy": False, "reason": "graph_missing", "graph_revision": graph.get("digest") if isinstance(graph, dict) else None}
    asset = identity["device"]
    nodes = {node.get("id"): node for node in graph.get("nodes") or []}
    if asset not in nodes:
        qualified = "%s:%s" % (identity["site"], identity["device"])
        asset = qualified if qualified in nodes else asset
    health = snapshot.get("health") if isinstance(snapshot, dict) else {}
    parent_edges = [
        edge for edge in graph.get("edges") or []
        if edge.get("source") == asset and dependency_edge_gates_recovery(edge)
    ]
    parents = [edge.get("target") for edge in parent_edges]
    groups = {}
    ungrouped = []
    for edge in parent_edges:
        if edge.get("group_id"):
            groups.setdefault(edge["group_id"], []).append(edge)
        else:
            ungrouped.append(edge.get("target"))
    def _status(parent):
        sample = health.get(parent)
        return sample.get("status") if isinstance(sample, dict) else None
    def _group_satisfied(edges):
        healthy = [edge.get("target") for edge in edges if _status(edge.get("target")) == "healthy"]
        op = str(edges[0].get("group_op") or "ANY_OF").upper()
        minimum = edges[0].get("group_minimum") or 1
        if op == "ALL_OF":
            return len(healthy) == len(edges)
        if op == "N_OF_M":
            return len(healthy) >= int(minimum)
        return bool(healthy)
    missing_required = [parent for parent in ungrouped if parent not in health]
    for edges in groups.values():
        if not _group_satisfied(edges) and not any(_status(edge.get("target")) == "unhealthy" for edge in edges):
            missing_required.extend(edge.get("target") for edge in edges if edge.get("target") not in health)
    failed = [node_id for node_id, sample in health.items() if isinstance(sample, dict) and sample.get("status") == "unhealthy"]
    impact = dependency_port_impact(graph, failed or [], health, stamp)
    upstream = asset in (impact.get("directly_affected") or []) or asset in (impact.get("indirectly_affected") or [])
    unknown_upstream = bool(missing_required) or any(_status(parent) == "unknown" for parent in ungrouped)
    groups_satisfied = all(_group_satisfied(edges) for edges in groups.values())
    ungrouped_healthy = all(_status(parent) == "healthy" for parent in ungrouped)
    if upstream:
        state = "UNSATISFIED"
        reason = "upstream_unhealthy"
    elif missing_required:
        state = "UNKNOWN"
        reason = "required_health_missing"
    elif unknown_upstream:
        state = "UNKNOWN"
        reason = "upstream_health_unknown"
    elif not parents:
        # The asset is stored, and no logical dependency remains to wait on.
        state = "SATISFIED"
        reason = None
    elif parents and groups_satisfied and ungrouped_healthy:
        state = "SATISFIED"
        reason = None
    else:
        state = "UNKNOWN"
        reason = "dependency_set_unresolved"
    return {
        "state": state,
        "upstream_unhealthy": upstream,
        "impact": impact,
        "health": health,
        "graph_revision": graph.get("digest"),
        "asset": asset,
        "reason": reason,
        "missing_required": missing_required,
    }

def adaptive_apply_runtime_decision(database, case, target, settings, correlations, existing_fast_path, now=None):
    live_correlations = correlations if correlations else adaptive_current_correlations(database, case)
    context = adaptive_runtime_context_from_case(case, target, settings, live_correlations, database, now)
    reevaluation = adaptive_dependency_reevaluation(database, case, target, now)
    if reevaluation.get("upstream_unhealthy"):
        context["upstream_unhealthy"] = True
    elif reevaluation.get("state") == "UNKNOWN" and reevaluation.get("reason") in (
        "required_health_missing",
        "upstream_health_unknown",
        "dependency_set_unresolved",
    ):
        context["dependency_unknown"] = True
    context["existing_fast_path_ok"] = bool(existing_fast_path)
    context["dependency_reevaluation"] = reevaluation
    unified = None
    try:
        loaded = dependency_port_graph_load(database, now)
        snapshot = dependency_port_health_snapshot(database, now)
        unified = dependency_port_unified_decision(
            {
                "incident_id": case.get("id"),
                "generation": case.get("generation"),
                "site_id": context.get("site"),
                "asset_id": reevaluation.get("asset") or context.get("device"),
                "health": snapshot.get("health") or {},
                "evidence_revision": snapshot.get("status"),
            },
            loaded,
            context.get("lookup"),
            {"emergency_stop": context.get("emergency_stop"), "authorized": settings.get("auto_mode") in ("safe", "full") if isinstance(settings, dict) else False},
            now,
        )
    except Exception:
        unified = {"recommended_action": "DIAGNOSE_FIRST", "uncertainty": "high", "reason": "unified_decision_unavailable"}
    decision = adaptive_recovery_decide(context, now)
    if unified and unified.get("recommended_action") == "RECOVER_UPSTREAM_FIRST" and decision.get("decision") not in ("ESCALATE_TO_OPERATOR", "SUPPRESS_REPEATED_REPAIR"):
        if reevaluation.get("upstream_unhealthy") or context.get("upstream_unhealthy"):
            decision = dict(decision)
            decision.update(decision="INVESTIGATE_UPSTREAM", reason="unified_dependency_decision")
    decision["participants"] = {
        "repair_memory": context.get("memory_status"),
        "failed_attempts": (context.get("failed") or {}).get("state"),
        "cooldown": (context.get("cooldown") or {}).get("state"),
        "dependency": reevaluation.get("state"),
        "unified": None if not unified else unified.get("recommended_action"),
        "evidence": context.get("evidence_state"),
        "restrictions": context.get("restriction_reasons"),
    }
    decision["unified"] = unified
    recovery_port_persist_decision(database, case["id"], case["generation"], decision, now)
    mode = context["mode"]
    block = False
    if mode == "ENFORCED":
        if decision["decision"] in ("SUPPRESS_REPEATED_REPAIR", "INVESTIGATE_UPSTREAM", "WAIT_FOR_EVIDENCE", "ESCALATE_TO_OPERATOR", "OBSERVE_RECOVERY", "ALTERNATIVE_REMEDIATION"):
            block = True
        if decision["decision"] == "REUSE_VERIFIED_RUNBOOK" and not existing_fast_path:
            block = True
        if context["failed"].get("state") == "MEMORY_UNAVAILABLE":
            block = True
    return {
        "mode": mode,
        "decision": decision,
        "block_dispatch": block,
        "allow_fast_path": mode != "ENFORCED" or (decision["decision"] == "REUSE_VERIFIED_RUNBOOK" and existing_fast_path and not block),
        "shadow": mode == "SHADOW",
        "explanation_sk": adaptive_slovak_explanation(decision),
        "context": {key: context[key] for key in ("site", "device", "service", "action_id", "enrollment_digest", "target_hash", "stable_verified_count")},
        "authority": "none",
    }

def adaptive_enforced_hold(database, case, target, adaptive, now=None):
    """Collect bounded diagnostics when enforced recovery is suppressed."""
    if not isinstance(adaptive, dict) or adaptive.get("mode") != "ENFORCED" or not adaptive.get("block_dispatch"):
        return None
    checks = ["host_health", "storage_health", "memory_health", "dependency_health", "application_health", "docker_health", "network_health"]
    observations = adaptive_collect_diagnostics(database, case, target, now)
    try:
        plan = recovery_port_diagnostic_plan(database, case.get("id"), case.get("generation"), checks, observations, now)
    except RuntimeError:
        plan = {"checks": [], "state": "MEMORY_UNAVAILABLE"}
    plan["observations"] = observations
    plan["storage_unavailable"] = any(item.get("check") == "storage_health" and item.get("status") in ("FAILED", "UNREACHABLE", "DEGRADED") for item in observations)
    decision = (adaptive.get("decision") or {}).get("decision")
    explanation = adaptive.get("explanation_sk") or "Opakovaná oprava je pozastavená."
    if plan.get("storage_unavailable"):
        explanation += " Úložisko nie je dostupné."
    elif decision != "ESCALATE_TO_OPERATOR":
        explanation += " Najprv prebieha ohraničená diagnostika."
    return {"diagnosis": plan, "explanation_sk": explanation, "escalate": True, "decision": decision}


def adaptive_pre_dispatch_guard(database, case, target, settings, now=None):
    correlations = adaptive_current_correlations(database, case)
    reevaluation = adaptive_dependency_reevaluation(database, case, target, now)
    applied = adaptive_apply_runtime_decision(database, case, target, settings, correlations, False, now)
    if applied["mode"] != "ENFORCED":
        return {"allow": True, "reason": "mode_does_not_change_dispatch", "reevaluation": reevaluation, "authority": "none"}
    if settings.get("emergency_stop") is not False:
        return {"allow": False, "reason": "emergency_stop", "authority": "none"}
    context = adaptive_runtime_context_from_case(case, target, settings, correlations, database, now)
    if context.get("quarantine") or context.get("stale_generation") or context.get("pending_dispatch"):
        return {"allow": False, "reason": "existing_restriction", "restrictions": context.get("restriction_reasons"), "authority": "none"}
    decision = applied["decision"]
    # An explicit hold stays the reported reason even when dependency health is
    # also unknown. Unknown health may still refuse a dispatch the decision allows.
    if applied["block_dispatch"] or decision["decision"] not in ("REUSE_VERIFIED_RUNBOOK", "DIAGNOSE_FIRST"):
        return {"allow": False, "reason": decision["reason"], "decision": decision, "authority": "none"}
    if reevaluation.get("upstream_unhealthy"):
        return {"allow": False, "reason": "upstream_dependency_unhealthy", "reevaluation": reevaluation, "decision": applied.get("decision"), "authority": "none"}
    if (
        reevaluation.get("state") == "UNKNOWN"
        and reevaluation.get("reason") in ("required_health_missing", "upstream_health_unknown", "dependency_set_unresolved")
    ):
        return {"allow": False, "reason": "required_dependency_health_unknown", "reevaluation": reevaluation, "decision": applied.get("decision"), "authority": "none"}
    return {"allow": True, "reason": "existing_policy", "decision": applied["decision"], "reevaluation": reevaluation, "authority": "none"}
