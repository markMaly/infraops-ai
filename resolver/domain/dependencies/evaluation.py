"""Dependency impact, groups, redundancy, and recovery order."""
import hashlib
import json
import time

from resolver.domain.contracts.observation_clock import finite_measurement, observation_time
def _call_existing(name):
    fn = globals().get(name)
    if callable(fn):
        return fn
    return None


from resolver.domain.dependencies.model import (
    CRITICALITY_KINDS,
    DEPENDENCY_CRITICALITY_LEVELS,
    LAYERS,
    WHAT_IF_QUESTIONS,
    canonical_confidence,
)

LOGICAL_DEPENDENCY_REL_TYPES = (
    "DEPENDS_ON", "HOSTED_ON", "RUNS_ON", "STORED_ON", "MOUNTED_FROM", "RESOLVES_VIA",
    "ROUTED_THROUGH", "POWERED_BY", "POWERED_BY_POE", "REQUIRES_NETWORK", "REQUIRES_DNS",
    "REQUIRES_STORAGE", "REQUIRES_DATABASE", "MONITORED_BY", "MANAGED_BY", "CONTROLLED_BY",
    "BACKED_UP_BY",
)


def dependency_edge_gates_recovery(edge):
    """True when an edge is a logical dependency that recovery may wait on."""
    if not isinstance(edge, dict) or edge.get("rel_type") not in LOGICAL_DEPENDENCY_REL_TYPES:
        return False
    if canonical_confidence(edge.get("confidence")) in ("INFERRED", "UNVERIFIED", "STALE", "CONFLICTING") and edge.get("verification_status") != "confirmed":
        # Physical adjacency, inference, and stale rows do not become logical dependencies.
        return False
    return True


def dependency_adjacency(graph):
    return _adjacency(graph)


def _adjacency(graph):
    children = {}
    parents = {}
    groups = {}
    for edge in graph.get("edges") or []:
        if not dependency_edge_gates_recovery(edge):
            continue
        child, parent = edge["source"], edge["target"]
        # DEPENDS_ON stored as source depends on target.
        parents.setdefault(child, []).append(edge)
        children.setdefault(parent, set()).add(child)
        if edge.get("group_id"):
            groups.setdefault(edge["group_id"], {"op": edge.get("group_op") or "ANY_OF", "minimum": edge.get("group_minimum") or 1, "members": set(), "child": child})
            groups[edge["group_id"]]["members"].add(parent)
            if edge.get("group_op"):
                groups[edge["group_id"]]["op"] = edge.get("group_op")
            if edge.get("group_minimum"):
                groups[edge["group_id"]]["minimum"] = edge.get("group_minimum")
    return children, parents, groups

def dependency_impact(graph, failed, health=None, now=None):
    stamp = observation_time(now)
    health = health if isinstance(health, dict) else {}
    failed_set = set(failed if isinstance(failed, (list, tuple, set)) else [failed])
    children, parents, groups = _adjacency(graph)
    affected = set(failed_set)
    unknown = set()
    redundant_ok = set()
    nodes = {node["id"] for node in graph.get("nodes") or []} | failed_set
    grouped = any(edge.get("group_id") for edges in parents.values() for edge in edges)
    if not grouped:
        pending = list(failed_set)
        seen = set(failed_set)
        while pending:
            parent = pending.pop()
            for child in children.get(parent, ()):
                if child in seen:
                    continue
                edges = parents.get(child) or []
                mandatory = [edge for edge in edges if edge.get("criticality") != "optional"]
                if any(edge["target"] in affected for edge in mandatory):
                    affected.add(child)
                    seen.add(child)
                    pending.append(child)
    else:
        changed = True
        guard = 0
        while changed and guard < len(nodes) + 5:
            guard += 1
            changed = False
            for child, edges in parents.items():
                if child in affected:
                    continue
                mandatory = [edge for edge in edges if not edge.get("group_id") and edge.get("criticality") != "optional"]
                if any(edge["target"] in affected for edge in mandatory):
                    affected.add(child)
                    changed = True
                    continue
                child_groups = {}
                for edge in edges:
                    if edge.get("group_id"):
                        child_groups.setdefault(edge["group_id"], []).append(edge)
                for group_id, members in child_groups.items():
                    member_health = dict(health)
                    for edge in members:
                        parent = edge["target"]
                        if parent in affected or parent in failed_set:
                            member_health[parent] = {"status": "unhealthy", "sample_time": stamp}
                    verdict = dependency_group_satisfied(members[0].get("group_op") or groups.get(group_id, {}).get("op"), [edge["target"] for edge in members], member_health, stamp, groups.get(group_id, {}).get("minimum") or members[0].get("group_minimum") or 1)
                    if verdict["state"] == "UNSATISFIED":
                        affected.add(child)
                        changed = True
                    elif verdict["state"] == "UNKNOWN":
                        unknown.add(child)
                    elif any(edge["target"] in affected or edge["target"] in failed_set for edge in members):
                        redundant_ok.add(child)
    direct = sorted(node for node in affected if node not in failed_set and any(edge["target"] in failed_set for edge in parents.get(node, [])))
    indirect = sorted(node for node in affected if node not in failed_set and node not in direct)
    unaffected = sorted(node for node in nodes if node not in affected and node not in unknown)
    sites = sorted({node["site"] for node in graph.get("nodes") or [] if node["id"] in affected})
    impact_class = "UNKNOWN_IMPACT" if unknown and not affected - failed_set else "FULL_OUTAGE" if len(affected) > 1 else "NO_OBSERVED_IMPACT"
    if redundant_ok and affected - failed_set:
        impact_class = "PARTIAL_OUTAGE"
    elif redundant_ok and not (affected - failed_set):
        impact_class = "REDUNDANCY_LOST"
    return {
        "failed": sorted(failed_set),
        "directly_affected": direct,
        "indirectly_affected": indirect,
        "potentially_affected": sorted(unknown),
        "unaffected_with_redundancy": sorted(redundant_ok),
        "unaffected": unaffected,
        "unknown_impact": sorted(unknown),
        "affected_sites": sites,
        "counts": {
            "failed": len(failed_set),
            "direct": len(direct),
            "indirect": len(indirect),
            "unknown": len(unknown),
            "unaffected": len(unaffected),
        },
        "impact_class": impact_class,
        "cycles_handled": True,
        "authority": "none",
        "simulation_only": True,
    }

def dependency_shared_upstream(graph, failed_nodes):
    children, parents, _groups = _adjacency(graph)
    failed = [node for node in failed_nodes if isinstance(node, str)]
    if len(failed) < 2:
        return {"primary": None, "linked": failed, "evidence": "insufficient", "authority": "none"}
    ancestor_sets = []
    for node in failed:
        seen = set()
        todo = [edge["target"] for edge in parents.get(node, [])]
        while todo:
            item = todo.pop()
            if item in seen:
                continue
            seen.add(item)
            todo.extend(edge["target"] for edge in parents.get(item, []))
        ancestor_sets.append(seen)
    shared = set.intersection(*ancestor_sets) if ancestor_sets else set()
    confirmed = []
    for candidate in sorted(shared):
        edges = [edge for node in failed for edge in parents.get(node, []) if edge["target"] == candidate]
        if edges and all(canonical_confidence(edge.get("confidence")) in ("CONFIRMED", "OBSERVED") for edge in edges):
            confirmed.append(candidate)
    primary = confirmed[0] if confirmed else None
    return {
        "primary": primary,
        "linked": failed,
        "shared_upstreams": confirmed,
        "do_not_recover_downstream_independently": bool(primary),
        "preserve_downstream_history": True,
        "correlation_alone_insufficient": primary is None,
        "authority": "none",
    }

def dependency_redundancy(graph, subject, health=None, now=None):
    stamp = observation_time(now)
    health = health if isinstance(health, dict) else {}
    _children, parents, groups = _adjacency(graph)
    edges = parents.get(subject, [])
    grouped = [edge for edge in edges if edge.get("group_id")]
    if not grouped:
        return {"subject": subject, "state": "UNKNOWN_IMPACT", "reason": "no_enrolled_redundancy", "authority": "none"}
    healthy = []
    failed = []
    unknown = []
    for edge in grouped:
        sample = health.get(edge["target"])
        if edge.get("confidence") in ("INFERRED", "STALE", "UNKNOWN"):
            unknown.append(edge["target"])
            continue
        if not isinstance(sample, dict) or not finite_measurement(sample.get("sample_time")) or stamp - sample["sample_time"] > 120:
            unknown.append(edge["target"])
        elif sample.get("status") == "healthy":
            healthy.append(edge["target"])
        else:
            failed.append(edge["target"])
    if healthy and failed:
        state = "REDUNDANCY_LOST" if not unknown else "UNKNOWN_IMPACT"
        if healthy:
            state = "DEGRADED" if failed else state
            state = "PARTIAL_OUTAGE" if failed and healthy else state
    elif healthy and not failed and not unknown:
        state = "NO_OBSERVED_IMPACT"
    elif failed and not healthy:
        state = "FULL_OUTAGE" if not unknown else "UNKNOWN_IMPACT"
    else:
        state = "UNKNOWN_IMPACT"
    if failed and healthy:
        state = "REDUNDANCY_LOST"
    return {"subject": subject, "state": state, "healthy": healthy, "failed": failed, "unknown": unknown, "configured_redundancy_not_assumed": True, "authority": "none"}

def dependency_spof(graph):
    children, parents, groups = _adjacency(graph)
    findings = []
    hosted = {}
    for edge in graph.get("edges") or []:
        if edge.get("rel_type") == "HOSTED_ON":
            hosted.setdefault(edge["target"], set()).add(edge["source"])
    for parent, dependents in sorted(children.items()):
        if len(dependents) < 2:
            continue
        findings.append({
            "component": parent,
            "dependents": sorted(dependents),
            "failure_scenario": "loss_of_" + parent,
            "estimated_impact": len(dependents),
            "existing_redundancy": False,
            "missing_redundancy": True,
            "recommended_improvement": "Add an independent path that does not share this component.",
            "evidence_confidence": "CONFIGURATION_VERIFIED",
        })
    for host, guests in hosted.items():
        if len(guests) >= 2:
            findings.append({
                "component": host,
                "dependents": sorted(guests),
                "message_sk": "Zariadenia %s bežia na rovnakom fyzickom hostiteľovi %s. Výpadok hostiteľa môže vyradiť všetky." % (", ".join(sorted(guests)), host),
                "failure_scenario": "shared_host_failure",
                "estimated_impact": len(guests),
                "existing_redundancy": False,
                "missing_redundancy": True,
                "recommended_improvement": "These dependents share one host; configured service redundancy is not host redundancy.",
                "evidence_confidence": "OBSERVED",
                "hidden_shared_dependency": True,
            })
    existing = _call_existing("detect_spofs")
    return {"findings": findings, "legacy_consulted": bool(existing), "authority": "none"}

def dependency_pre_change(graph, target, health=None, now=None):
    impact = dependency_impact(graph, [target], health, now)
    management = [node["id"] for node in graph.get("nodes") or [] if node.get("node_type") in ("ROUTER", "SWITCH") and node["id"] in set(impact["directly_affected"] + impact["indirectly_affected"] + [target])]
    monitoring = [node["id"] for node in graph.get("nodes") or [] if node.get("node_type") == "MONITORING_SERVICE" and node["id"] in set(impact["directly_affected"] + impact["indirectly_affected"])]
    missing = impact["impact_class"] == "UNKNOWN_IMPACT" or bool(impact["unknown_impact"])
    return {
        "target": target,
        "impact": impact,
        "management_access_risk": management,
        "monitoring_loss": monitoring,
        "other_sites": [site for site in impact["affected_sites"]],
        "independently_verifiable": not missing,
        "execute_allowed": False if missing or management else True,
        "physical_changes": False,
        "authority": "none",
    }

def dependency_what_if(graph, question=None, targets=None, health=None, now=None):
    action = WHAT_IF_QUESTIONS.get(question or "", "remove_node")
    targets = list(targets or [])
    if action == "dependents":
        children, _parents, _groups = _adjacency(graph)
        collected = set()
        todo = list(targets)
        while todo:
            node = todo.pop()
            for child in children.get(node, ()):
                if child not in collected:
                    collected.add(child)
                    todo.append(child)
        result = {"question": question, "dependents": sorted(collected), "count": len(collected)}
    elif action == "redundancy":
        result = dependency_redundancy(graph, targets[0] if targets else "", health, now)
    elif action == "criticality":
        ranked = [dependency_criticality(graph, node["id"]) for node in graph.get("nodes") or []]
        ranked.sort(key=lambda row: DEPENDENCY_CRITICALITY_LEVELS.index(row["level"]) if row["level"] in DEPENDENCY_CRITICALITY_LEVELS else 99)
        result = {"ranking": ranked[:10]}
    elif action == "site_failure":
        site = targets[0] if targets else ""
        failed = [node["id"] for node in graph.get("nodes") or [] if node.get("site") == site]
        result = dependency_impact(graph, failed, health, now)
    else:
        result = dependency_impact(graph, targets, health, now)
    return {
        "question": question,
        "action": action,
        "result": result,
        "physical_changes": False,
        "simulation_only": True,
        "authority": "none",
    }

def dependency_recovery_order(graph, unhealthy):
    children, parents, _groups = _adjacency(graph)
    pending = set(unhealthy or [])
    order = []
    visiting = set()
    seen = set()

    def visit(node):
        if node in seen or node not in pending:
            return
        if node in visiting:
            return
        visiting.add(node)
        for edge in parents.get(node, []):
            visit(edge["target"])
        visiting.remove(node)
        seen.add(node)
        order.append(node)

    for node in sorted(pending):
        visit(node)
    independent = []
    remaining = set(order)
    while remaining:
        ready = [node for node in sorted(remaining) if all(edge["target"] not in remaining for edge in parents.get(node, []))]
        if not ready:
            independent.append(sorted(remaining))
            break
        independent.append(ready)
        remaining -= set(ready)
    return {
        "order": order,
        "independent_groups": independent,
        "hardcoded_global_sequence": False,
        "verify_prerequisite_before_dependent": True,
        "authority": "none",
    }

def dependency_criticality(graph, node_id, *, adjacency=None, edges_by_node=None, nodes_by_id=None, edge_flags=None):
    children, parents, _groups = adjacency if adjacency is not None else _adjacency(graph)
    dependents = children.get(node_id, set())
    if nodes_by_id is None:
        node = next((item for item in graph.get("nodes") or [] if item["id"] == node_id), None)
    else:
        node = nodes_by_id.get(node_id)
    if edge_flags is not None:
        # False means the node has edges and none are incomplete. Missing key means no edges.
        flag = edge_flags.get(node_id)
        missing = flag is None or flag
    elif edges_by_node is None:
        edges = [edge for edge in graph.get("edges") or [] if edge.get("source") == node_id or edge.get("target") == node_id]
        missing = not edges or any(edge.get("confidence") in ("UNKNOWN", "STALE", "INFERRED") for edge in edges)
    else:
        edges = edges_by_node.get(node_id, [])
        missing = not edges or any(edge.get("confidence") in ("UNKNOWN", "STALE", "INFERRED") for edge in edges)
    reasons = []
    if not node:
        return {"id": node_id, "level": "UNKNOWN", "reasons": ["Node is not in the persisted graph."], "authority": "none"}
    if missing:
        reasons.append("Topology evidence is incomplete or unverified, so criticality confidence is reduced.")
        level = "UNKNOWN" if not dependents else "HIGH"
    elif len(dependents) >= 4:
        level = "CRITICAL"
        reasons.append("Multiple enrolled dependents require this component.")
    elif len(dependents) >= 2:
        level = "HIGH"
        reasons.append("More than one enrolled dependent uses this component.")
    elif dependents:
        level = "MEDIUM"
        reasons.append("At least one enrolled dependent uses this component.")
    else:
        level = "LOW"
        reasons.append("No enrolled dependents were found on verified edges.")
    if any(edge.get("criticality") == "redundant" for edge in parents.get(node_id, [])):
        reasons.append("Some dependencies are enrolled as redundant; redundancy still needs current health evidence.")
    return {"id": node_id, "level": level, "reasons": reasons, "dependents": sorted(dependents), "authority": "none"}

def dependency_group_satisfied(op, members, health, now=None, minimum=1):
    stamp = observation_time(now)
    health = health if isinstance(health, dict) else {}
    unique = []
    for member in members or []:
        if member not in unique:
            unique.append(member)
    live, failed, unknown = [], [], []
    for member in unique:
        sample = health.get(member)
        if isinstance(sample, dict) and sample.get("status") in ("unhealthy", "failed", "down") and finite_measurement(sample.get("sample_time")) and float(sample["sample_time"]) <= stamp + 5 and stamp - float(sample["sample_time"]) <= 120:
            failed.append(member)
            continue
        if (
            not isinstance(sample, dict)
            or sample.get("status") != "healthy"
            or not finite_measurement(sample.get("sample_time"))
            or float(sample["sample_time"]) > stamp + 5
            or stamp - float(sample["sample_time"]) > 120
        ):
            unknown.append(member)
        else:
            live.append(member)
    op = "ANY_OF" if op in ("OR", "ANY_OF") else "ALL_OF" if op in ("AND", "ALL_OF") else op
    if op == "N_OF_M" and (type(minimum) is not int or minimum < 1 or minimum > max(len(unique), 1)):
        return {"op": op, "live": live, "failed": failed, "unknown": unknown, "satisfied": False, "state": "UNSATISFIED", "reason": "impossible_group", "configured_is_not_healthy": True}
    if op == "ALL_OF":
        if failed:
            state = "UNSATISFIED"
        elif len(live) == len(unique) and unique:
            state = "SATISFIED"
        else:
            state = "UNKNOWN"
    elif op == "N_OF_M":
        need = int(minimum)
        if len(live) >= need:
            state = "SATISFIED"
        elif len(live) + len(unknown) < need:
            state = "UNSATISFIED"
        else:
            state = "UNKNOWN"
    else:
        if live:
            state = "SATISFIED"
        elif unique and len(failed) == len(unique):
            state = "UNSATISFIED"
        else:
            state = "UNKNOWN"
    return {"op": op, "live": live, "failed": failed, "unknown": unknown, "satisfied": state == "SATISFIED", "state": state, "minimum": minimum, "configured_is_not_healthy": True}

def dependency_cascade(graph, failed, health=None, now=None, monitoring=None):
    impact = dependency_impact(graph, failed, health, now)
    states = {}
    failed_set = set(impact["failed"])
    for node in graph.get("nodes") or []:
        ident = node["id"]
        if ident in failed_set:
            states[ident] = "DIRECTLY_FAILED"
        elif ident in impact["directly_affected"] or ident in impact["indirectly_affected"]:
            states[ident] = "DEPENDENCY_IMPACTED"
        elif ident in impact["unaffected_with_redundancy"]:
            states[ident] = "REDUNDANCY_LOST"
        elif ident in impact["unknown_impact"]:
            states[ident] = "UNKNOWN"
        else:
            states[ident] = "UNAFFECTED"
    monitoring = monitoring if isinstance(monitoring, dict) else {}
    blind = []
    for ident, sample in monitoring.items():
        if not isinstance(sample, dict) or sample.get("status") in (None, "unknown", "unavailable"):
            blind.append(ident)
            if states.get(ident) == "UNAFFECTED":
                states[ident] = "UNKNOWN"
    shared = dependency_shared_upstream(graph, list(failed_set))
    return {
        "states": states,
        "impact": impact,
        "shared_root": shared,
        "monitoring_blind_spots": blind,
        "verified_alternative_not_marked_failed": impact["unaffected_with_redundancy"],
        "authority": "none",
        "power_failure_claimed": False,
    }

def dependency_scenario(kind, graph, health=None, now=None, evidence=None):
    evidence = evidence if isinstance(evidence, dict) else {}
    health = health if isinstance(health, dict) else {}
    stamp = observation_time(now)
    messages = {
        "switch": "Prepínač je nedostupný. Dopad počítam len z uložených závislostí. Výpadok napájania netvrdím bez dôkazu o napájaní.",
        "host": "Hostiteľ je nedostupný. Služby na ňom nereštartujem samostatne, kým hostiteľ nie je overene dostupný.",
        "nas": "Úložisko nie je overene dostupné. Aplikačné reštarty neopakujem a dáta, zväzky ani zálohy nemením.",
        "dns": "DNS hodnotím oddelene od IP konektivity. Výpadok DNS nie je automaticky úplný výpadok internetu.",
        "wan": "Multi-WAN vyhodnocujem z existujúcej evidencie ciest. Nakonfigurovaná záloha nie je dôkaz funkčného failoveru.",
        "smarthome": "Smart home hodnotím len čítaním. Kúrenie, zámky, svetlá ani alarmy neovládam.",
        "monitoring": "Monitoring nedokáže spoľahlivo ohlásiť vlastný úplný výpadok bez nezávislého dôkazu.",
    }
    target = evidence.get("target")
    failed = evidence.get("failed") or ([target] if target else [])
    cascade = dependency_cascade(graph, failed, health, stamp, evidence.get("monitoring"))
    suppress = kind in ("switch", "host", "nas") and bool(cascade["impact"]["directly_affected"] or cascade["impact"]["indirectly_affected"])
    affected = cascade["impact"]["directly_affected"] + cascade["impact"]["indirectly_affected"]
    confirmed = [node for node in affected if isinstance(health.get(node), dict) and health[node].get("status") == "unhealthy"]
    unknown = [node for node in affected if node not in confirmed]
    message = messages.get(kind, "Vyhodnotenie používa len aktuálne dôkazy.")
    if kind == "switch" and target:
        message = (
            "Prepínač %s je nedostupný. Identifikovala som %s potenciálne ovplyvnených zariadení. "
            "Pri %s zariadeniach bola nedostupnosť potvrdená. Stav %s zariadení zatiaľ nepoznám. "
            "Výpadok napájania netvrdím bez dôkazu o napájaní."
            % (target, len(affected), len(confirmed), len(unknown))
        )
    if kind == "wan":
        backup = evidence.get("backup")
        sample = health.get(backup) if backup else None
        if isinstance(sample, dict) and sample.get("status") == "healthy":
            message = "Starlink je nedostupný. Internet funguje cez záložné 5G pripojenie. Lokalita momentálne nemá ďalšiu potvrdenú funkčnú zálohu."
    return {
        "kind": kind,
        "message_sk": message,
        "confirmed_unavailable": confirmed,
        "unknown_devices": unknown,
        "cascade": cascade,
        "suppress_downstream_remediation": suppress,
        "physical_writes": False,
        "simulation_only": True,
        "authority": "none",
        "data_mutation": False,
    }

def dependency_blast_paths(graph, target, limit=200):
    children, parents, _groups = _adjacency(graph)
    paths = []
    todo = [(target, [target])]
    seen = set()
    while todo and len(paths) < limit:
        node, path = todo.pop(0)
        if node in seen:
            continue
        seen.add(node)
        kids = sorted(children.get(node, ()))
        if not kids and len(path) > 1:
            paths.append(path)
        for child in kids:
            if child not in path:
                todo.append((child, path + [child]))
    return {"target": target, "paths": paths, "bounded": True, "cycles_stopped": True, "authority": "none"}

def dependency_recovery_plan(graph, unhealthy):
    order = dependency_recovery_order(graph, unhealthy)
    children, parents, _groups = _adjacency(graph)
    pending = set(unhealthy or [])
    cyclic = False
    for node in pending:
        seen = set()
        todo = [edge["target"] for edge in parents.get(node, [])]
        while todo:
            item = todo.pop()
            if item == node:
                cyclic = True
                break
            if item in seen:
                continue
            seen.add(item)
            todo.extend(edge["target"] for edge in parents.get(item, []))
        if cyclic:
            break
    if cyclic:
        return {**order, "automatic_progression": False, "reason": "unresolved_cycle", "operator_required": True}
    return {**order, "automatic_progression": True, "revalidate_between_steps": True, "operator_required": False}

def dependency_learn_candidate(incidents):
    rows = [row for row in (incidents or []) if isinstance(row, dict)]
    supporting = [row for row in rows if row.get("b_recovered_after_a") is True]
    contradictory = [row for row in rows if row.get("b_recovered_after_a") is False]
    sample = len(rows)
    confidence = "INFERRED" if len(supporting) >= 5 and not contradictory else "UNVERIFIED"
    proposal = None
    if confidence == "INFERRED":
        proposal = "Opakovane som videla, že služba sa obnovila až po nadradenom prvku. Toto je kandidát na závislosť, nie potvrdený fakt."
    return {
        "supporting": len(supporting),
        "contradictory": len(contradictory),
        "sample_size": sample,
        "confidence": confidence,
        "confirmed": False,
        "proposal_sk": proposal,
        "correlation_is_not_dependency": True,
        "authority": "none",
    }

def dependency_resilience_report(graph, health=None, now=None):
    nodes = graph.get("nodes") or []
    edges = graph.get("edges") or []
    confirmed = sum(1 for edge in edges if canonical_confidence(edge.get("confidence")) == "CONFIRMED")
    inferred = sum(1 for edge in edges if canonical_confidence(edge.get("confidence")) == "INFERRED")
    stale = sum(1 for edge in edges if canonical_confidence(edge.get("confidence")) == "STALE")
    unknown = sum(1 for edge in edges if canonical_confidence(edge.get("confidence")) in ("UNVERIFIED", "CONFLICTING"))
    coverage = 0 if not nodes else round(len({edge["source"] for edge in edges} | {edge["target"] for edge in edges}) / max(len(nodes), 1), 3)
    incomplete = coverage < 1 or not edges
    categories = {}
    for name, types in (("Network", LAYERS["L2"]), ("Compute", LAYERS["L3"]), ("Storage", ("STORAGE", "NETWORK_SHARE")), ("Monitoring", ("MONITORING_SERVICE",)), ("DNS", ("DNS_SERVER",)), ("Smart Home", LAYERS["L5"]), ("Service availability", LAYERS["L4"])):
        present = [node for node in nodes if node.get("node_type") in types]
        categories[name] = {"assets": len(present), "assessment": "UNKNOWN" if not present else "PARTIAL" if incomplete else "EVIDENCE_PRESENT"}
    return {
        "inventory": len(nodes),
        "relationships": len(edges),
        "confirmed": confirmed,
        "inferred": inferred,
        "unknown": unknown,
        "stale": stale,
        "coverage": coverage,
        "spof": dependency_spof(graph)["findings"],
        "categories": categories,
        "score": None,
        "score_formula": "No numeric resilience score is published. Incomplete inventory lowers confidence and cannot produce a high-resilience claim.",
        "high_resilience_claimed": False,
        "incomplete_inventory": incomplete,
        "authority": "none",
    }

def dependency_simulate_isolated(graph, failed, health=None, now=None):
    snapshot = json.loads(json.dumps(graph, default=str))
    result = dependency_impact(snapshot, failed, health, now)
    return {**result, "simulation_only": True, "live_state_mutated": False, "published_as_incident": False, "authority": "none"}

def dependency_unified_decision(incident, graph, memory=None, policy=None, now=None):
    stamp = observation_time(now)
    policy = policy if isinstance(policy, dict) else {}
    memory = memory if isinstance(memory, dict) else {}
    failed = [incident.get("asset_id")] if incident.get("asset_id") else []
    cascade = dependency_cascade(graph, failed, incident.get("health"), stamp, incident.get("monitoring"))
    plan = dependency_recovery_plan(graph, failed + cascade["impact"]["directly_affected"])
    blocked = policy.get("emergency_stop") is not False or policy.get("authorized") is not True
    record = {
        "decision_id": hashlib.sha256(("%s:%s:%s" % (incident.get("incident_id"), incident.get("generation"), stamp)).encode()).hexdigest(),
        "incident_id": incident.get("incident_id"),
        "generation": incident.get("generation"),
        "site_id": incident.get("site_id"),
        "asset_id": incident.get("asset_id"),
        "graph_revision": graph.get("digest") or graph.get("revision"),
        "evidence_revision": incident.get("evidence_revision"),
        "root_cause_candidates": cascade["shared_root"],
        "affected_assets": cascade["impact"]["directly_affected"] + cascade["impact"]["indirectly_affected"],
        "affected_services": cascade["impact"]["directly_affected"],
        "historical_incidents": memory.get("exact") or [],
        "rejected_actions": ["downstream_restart"] if cascade["impact"]["directly_affected"] else [],
        "recommended_action": "DIAGNOSE_FIRST" if blocked or not plan.get("automatic_progression") else "RECOVER_UPSTREAM_FIRST",
        "dependency_preconditions": plan.get("order"),
        "simulation_result": dependency_simulate_isolated(graph, failed, incident.get("health"), stamp),
        "policy_result": "deny" if blocked else "existing_policy",
        "authorization_result": "denied" if blocked else "existing_authorization_required",
        "verification_plan": ["independent_health", "downstream_recheck", "stability"],
        "confidence": "OBSERVED",
        "uncertainty": "high" if cascade["impact"]["unknown_impact"] else "moderate",
        "decision_timestamp": stamp,
        "authority": "none",
        "execution_authorized": False,
    }
    return record

def dependency_benchmark(asset_count, relationship_count, now=None):
    stamp = observation_time(now)
    nodes = [{"id": "n%s" % i, "node_type": "HOST", "site": "lab", "label": "n%s" % i} for i in range(asset_count)]
    edges = []
    for i in range(relationship_count):
        source = "n%s" % (i % asset_count)
        target = "n%s" % ((i * 7 + 1) % asset_count)
        if source == target:
            target = "n%s" % ((i + 1) % asset_count)
        edges.append({"id": "e%s" % i, "source": source, "target": target, "rel_type": "DEPENDS_ON", "confidence": "CONFIRMED", "criticality": "mandatory", "verification_status": "observed", "site": "lab"})
    graph = {"nodes": nodes, "edges": edges}
    started = time.perf_counter()
    impact = dependency_impact(graph, ["n0"], {}, stamp)
    elapsed = time.perf_counter() - started
    return {"assets": asset_count, "relationships": relationship_count, "elapsed_seconds": elapsed, "affected": impact["counts"], "authority": "none"}
