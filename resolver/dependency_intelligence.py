"""Dependency intelligence over existing twin, topology, and impact engines.

This module does not discover the network. It projects enrolled observations and
administrator dependencies into a persistent graph used for impact, what-if,
recovery order, and criticality. Simulation never performs physical changes.
"""
import hashlib
import json
import math
import os
import re
import sqlite3
import time
from contextlib import closing

NODE_TYPES = (
    "SITE", "INTERNET_PROVIDER", "ROUTER", "SWITCH", "SWITCH_PORT", "VLAN", "ACCESS_POINT",
    "HOST", "VIRTUAL_MACHINE", "CONTAINER", "APPLICATION", "DATABASE", "STORAGE", "NETWORK_SHARE",
    "DNS_SERVER", "REVERSE_PROXY", "MONITORING_SERVICE", "SMART_HOME_CONTROLLER", "SMART_HOME_BRIDGE",
    "SMART_HOME_DEVICE", "AUTOMATION", "EXTERNAL_SERVICE",
)
REL_TYPES = (
    "CONNECTED_TO", "HOSTED_ON", "RUNS_ON", "DEPENDS_ON", "REQUIRES_NETWORK", "REQUIRES_DNS",
    "REQUIRES_STORAGE", "REQUIRES_DATABASE", "ROUTED_THROUGH", "RESOLVES_VIA", "STORED_ON",
    "MOUNTED_FROM", "AUTHENTICATES_VIA", "MONITORED_BY", "MANAGED_BY", "CONTROLLED_BY",
    "COMMUNICATES_VIA", "BACKED_UP_BY", "REDUNDANT_WITH", "FAILOVER_TO", "POWERED_BY",
    "POWERED_BY_POE", "TRIGGERED_BY", "TRIGGERS", "MEMBER_OF", "CONSUMES_DATA_FROM",
)
REL_ALIASES = {
    "RUNS_ON": "HOSTED_ON",
    "REQUIRES_STORAGE": "STORED_ON",
    "REQUIRES_DNS": "RESOLVES_VIA",
    "REQUIRES_NETWORK": "ROUTED_THROUGH",
    "POWERED_BY_POE": "POWERED_BY",
    "MANAGED_BY": "CONTROLLED_BY",
    "TRIGGERS": "TRIGGERED_BY",
}
CONFIDENCE = (
    "CONFIRMED", "OBSERVED", "INFERRED", "UNVERIFIED", "CONFLICTING", "STALE",
    "OPERATOR_CONFIRMED", "CONFIGURATION_VERIFIED", "UNKNOWN",
)
CONFIDENCE_MAP = {
    "OPERATOR_CONFIRMED": "CONFIRMED",
    "CONFIGURATION_VERIFIED": "CONFIRMED",
    "UNKNOWN": "UNVERIFIED",
}
STRENGTH = ("HARD", "SOFT", "OPTIONAL", "REDUNDANT", "UNKNOWN")
GROUP_OPS = ("ALL_OF", "ANY_OF", "N_OF_M", "AND", "OR")
LAYERS = {
    "L1": ("ROUTER", "SWITCH", "SWITCH_PORT", "ACCESS_POINT", "HOST", "STORAGE"),
    "L2": ("INTERNET_PROVIDER", "VLAN", "DNS_SERVER", "EXTERNAL_SERVICE"),
    "L3": ("VIRTUAL_MACHINE", "CONTAINER", "DATABASE", "NETWORK_SHARE", "STORAGE", "HOST"),
    "L4": ("APPLICATION", "MONITORING_SERVICE", "REVERSE_PROXY", "DNS_SERVER"),
    "L5": ("SMART_HOME_CONTROLLER", "SMART_HOME_BRIDGE", "SMART_HOME_DEVICE", "AUTOMATION"),
    "L6": ("SITE", "EXTERNAL_SERVICE", "APPLICATION"),
}
CASCADE_STATES = ("DIRECTLY_FAILED", "DEPENDENCY_IMPACTED", "DEGRADED", "REDUNDANCY_LOST", "AT_RISK", "UNAFFECTED", "UNKNOWN")
CRITICALITY_KINDS = ("mandatory", "optional", "redundant", "conditional", "monitoring", "management")
IMPACT_CLASSES = ("FULL_OUTAGE", "PARTIAL_OUTAGE", "DEGRADED", "REDUNDANCY_LOST", "NO_OBSERVED_IMPACT", "UNKNOWN_IMPACT")
CRITICALITY = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
DISCOVERY_SOURCES = (
    "topology_observations", "topology_inventory", "dependency_memory", "enrolled_dependencies",
    "docker_enrollment", "service_enrollment", "incident_correlation",
)
WHAT_IF_QUESTIONS = {
    "Čo sa stane, keď vypnem tento switch?": "remove_node",
    "Čo všetko závisí od QNAPu?": "dependents",
    "Čo prestane fungovať, keď vypnem NUC?": "remove_node",
    "Mám dostatočne redundantné DNS?": "redundancy",
    "Čo sa stane, keď vypadne Starlink?": "remove_node",
    "Ktoré zariadenie je najkritickejšie?": "criticality",
    "Čo sa stane, ak vypnem oba DNS servery?": "remove_nodes",
    "Čo všetko závisí od Fibara?": "dependents",
    "Prežije Malachov výpadok Bernolákova?": "site_failure",
}


def _finite(value):
    return type(value) in (int, float) and math.isfinite(value)


def _now(now):
    stamp = time.time() if now is None else now
    if not _finite(stamp) or stamp < 0:
        raise ValueError("Invalid dependency intelligence time")
    return float(stamp)


def _dependency_sqlite(database):
    db = sqlite3.connect(database, timeout=5)
    db.execute("PRAGMA busy_timeout=5000")
    return db


def dependency_intelligence_ensure_schema(db):
    db.execute(
        """CREATE TABLE IF NOT EXISTS di_nodes (
            id TEXT PRIMARY KEY, node_type TEXT NOT NULL, site TEXT NOT NULL, label TEXT NOT NULL,
            last_verified REAL, status TEXT NOT NULL)"""
    )
    db.execute(
        """CREATE TABLE IF NOT EXISTS di_edges (
            id TEXT PRIMARY KEY, source TEXT NOT NULL, target TEXT NOT NULL, rel_type TEXT NOT NULL,
            direction TEXT NOT NULL, site TEXT NOT NULL, evidence_source TEXT NOT NULL,
            discovered REAL NOT NULL, last_verified REAL NOT NULL, confidence TEXT NOT NULL,
            verification_status TEXT NOT NULL, conditions TEXT NOT NULL, criticality TEXT NOT NULL,
            group_id TEXT, group_op TEXT, manual INTEGER NOT NULL DEFAULT 0)"""
    )
    db.execute(
        """CREATE TABLE IF NOT EXISTS di_corrections (
            edge_id TEXT PRIMARY KEY, action TEXT NOT NULL, payload TEXT NOT NULL, observed REAL NOT NULL)"""
    )
    db.execute(
        """CREATE TABLE IF NOT EXISTS di_snapshots (
            seq INTEGER PRIMARY KEY, digest TEXT NOT NULL, payload TEXT NOT NULL, observed REAL NOT NULL)"""
    )
    db.execute(
        """CREATE TABLE IF NOT EXISTS di_changes (
            seq INTEGER PRIMARY KEY, change_type TEXT NOT NULL, subject TEXT NOT NULL,
            evidence TEXT NOT NULL, observed REAL NOT NULL, verified INTEGER NOT NULL)"""
    )


def canonical_confidence(value):
    text = str(value or "UNVERIFIED")
    return CONFIDENCE_MAP.get(text, text if text in ("CONFIRMED", "OBSERVED", "INFERRED", "UNVERIFIED", "CONFLICTING", "STALE") else "UNVERIFIED")


def canonical_relation(value):
    text = str(value or "DEPENDS_ON")
    return text if text in REL_TYPES else "DEPENDS_ON"


def _edge_id(source, target, rel_type, site):
    return hashlib.sha256(("%s|%s|%s|%s" % (source, target, rel_type, site)).encode()).hexdigest()


def _call_existing(name):
    fn = globals().get(name)
    if callable(fn):
        return fn
    return None


def dependency_discover(database, observations=None, now=None, allow_network=False):
    """Project already collected enrolled evidence. Unrestricted discovery is refused."""
    if allow_network:
        raise ValueError("Unrestricted network discovery is not permitted")
    stamp = _now(now)
    observations = observations if isinstance(observations, dict) else {}
    nodes, edges = {}, []

    def add_node(ident, node_type, site, label=None):
        if not isinstance(ident, str) or not _ID.fullmatch(ident):
            return
        if node_type not in NODE_TYPES:
            node_type = "HOST"
        nodes[ident] = {"id": ident, "node_type": node_type, "site": site or "legacy", "label": label or ident, "last_verified": stamp, "status": "observed"}

    def add_edge(source, target, rel_type, site, evidence, confidence, criticality="mandatory", group_id=None, group_op=None):
        rel_type = canonical_relation(rel_type)
        confidence = canonical_confidence(confidence)
        if source == target or rel_type not in REL_TYPES or confidence not in CONFIDENCE:
            return
        if confidence in ("INFERRED", "UNVERIFIED"):
            verification = "unverified"
        else:
            verification = "observed"
        edges.append({
            "id": _edge_id(source, target, rel_type, site or "legacy"),
            "source": source, "target": target, "rel_type": rel_type, "direction": "source_to_target",
            "site": site or "legacy", "evidence_source": evidence, "discovered": stamp, "last_verified": stamp,
            "confidence": confidence, "verification_status": verification, "conditions": "{}",
            "criticality": criticality if criticality in CRITICALITY_KINDS else "mandatory",
            "group_id": group_id, "group_op": group_op, "manual": 0,
        })

    enrolled = observations.get("dependencies")
    if enrolled is None:
        try:
            enrolled = json.loads(os.environ.get("INFRAOPS_DEPENDENCIES", "{}"))
        except (TypeError, ValueError):
            enrolled = {}
    if isinstance(enrolled, dict):
        for device, parents in enrolled.items():
            add_node(device, observations.get("node_types", {}).get(device, "HOST"), observations.get("sites", {}).get(device, "legacy"))
            if isinstance(parents, list):
                for parent in parents:
                    add_node(parent, observations.get("node_types", {}).get(parent, "HOST"), observations.get("sites", {}).get(parent, "legacy"))
                    add_edge(device, parent, "DEPENDS_ON", observations.get("sites", {}).get(device, "legacy"), "enrolled_dependencies", "CONFIRMED")

    groups = observations.get("redundant")
    if groups is None:
        try:
            groups = json.loads(os.environ.get("INFRAOPS_REDUNDANT_DEPENDENCIES", "{}"))
        except (TypeError, ValueError):
            groups = {}
    if isinstance(groups, dict):
        for device, entries in groups.items():
            add_node(device, "APPLICATION", observations.get("sites", {}).get(device, "legacy"))
            if not isinstance(entries, list):
                continue
            for index, entry in enumerate(entries):
                members = entry.get("members") if isinstance(entry, dict) else None
                if not isinstance(members, list):
                    continue
                group_id = "%s:or:%s" % (device, index)
                for member in members:
                    add_node(member, "HOST", observations.get("sites", {}).get(member, "legacy"))
                    add_edge(device, member, "DEPENDS_ON", observations.get("sites", {}).get(device, "legacy"), "enrolled_dependencies", "CONFIRMED", "redundant", group_id, "ANY_OF")

    topo_rows = observations.get("topology_observations")
    if topo_rows is None:
        try:
            with closing(_dependency_sqlite(database)) as db:
                if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='topology_observations'").fetchone():
                    topo_rows = db.execute("SELECT device,relation,peer,source,observed FROM topology_observations ORDER BY observed DESC LIMIT 500").fetchall()
                else:
                    topo_rows = []
        except sqlite3.Error:
            topo_rows = []
    for row in topo_rows or []:
        if isinstance(row, dict):
            device, relation, peer, source, observed = row.get("device"), row.get("relation"), row.get("peer"), row.get("source"), row.get("observed")
        else:
            device, relation, peer, source, observed = row[:5]
        if not _finite(observed) or stamp - float(observed) > 3600:
            continue
        add_node(str(device), "SWITCH" if source in ("lldp", "cdp", "fdb") else "HOST", "legacy")
        add_node(str(peer)[:128] if _ID.fullmatch(str(peer)[:128] or "x") else "peer", "HOST", "legacy")
        # Observed adjacency is not a confirmed dependency.
        add_edge(str(device), str(peer)[:128], "CONNECTED_TO", "legacy", "topology_observations", "OBSERVED", "optional")

    extra_nodes = observations.get("nodes") or []
    for node in extra_nodes:
        if isinstance(node, dict):
            add_node(node.get("id"), node.get("node_type") or "HOST", node.get("site") or "legacy", node.get("label"))
    extra_edges = observations.get("edges") or []
    for edge in extra_edges:
        if isinstance(edge, dict):
            add_edge(
                edge.get("source"), edge.get("target"), edge.get("rel_type") or "DEPENDS_ON",
                edge.get("site") or "legacy", edge.get("evidence_source") or "operator",
                edge.get("confidence") or "UNKNOWN", edge.get("criticality") or "mandatory",
                edge.get("group_id"), edge.get("group_op"),
            )
    return {"nodes": list(nodes.values()), "edges": edges, "sources": list(DISCOVERY_SOURCES), "unrestricted_network": False, "authority": "none"}


def dependency_graph_persist(database, graph, now=None):
    stamp = _now(now)
    graph = graph if isinstance(graph, dict) else {}
    with closing(_dependency_sqlite(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        dependency_intelligence_ensure_schema(db)
        corrections = {row[0]: row for row in db.execute("SELECT edge_id,action,payload,observed FROM di_corrections")}
        previous = {row[0] for row in db.execute("SELECT id FROM di_nodes")}
        db.execute("DELETE FROM di_edges WHERE manual=0")
        db.execute("DELETE FROM di_nodes")
        for node in graph.get("nodes") or []:
            db.execute(
                "INSERT OR REPLACE INTO di_nodes(id,node_type,site,label,last_verified,status) VALUES (?,?,?,?,?,?)",
                (node["id"], node["node_type"], node["site"], node["label"], node.get("last_verified") or stamp, node.get("status") or "observed"),
            )
        for edge in graph.get("edges") or []:
            correction = corrections.get(edge["id"])
            if correction and correction[1] == "reject":
                continue
            payload = edge
            if correction and correction[1] in ("confirm", "correct"):
                saved = json.loads(correction[2])
                payload = {**edge, **saved, "manual": 1, "confidence": "CONFIRMED" if correction[1] == "confirm" else saved.get("confidence", edge["confidence"])}
            db.execute(
                """INSERT OR REPLACE INTO di_edges(
                    id,source,target,rel_type,direction,site,evidence_source,discovered,last_verified,confidence,
                    verification_status,conditions,criticality,group_id,group_op,manual)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    payload["id"], payload["source"], payload["target"], payload["rel_type"], payload["direction"],
                    payload["site"], payload["evidence_source"], payload["discovered"], payload["last_verified"],
                    payload["confidence"], payload["verification_status"], payload["conditions"], payload["criticality"],
                    payload.get("group_id"), payload.get("group_op"), int(payload.get("manual") or 0),
                ),
            )
        current = {node["id"] for node in graph.get("nodes") or []}
        for added in sorted(current - previous):
            db.execute("INSERT INTO di_changes(change_type,subject,evidence,observed,verified) VALUES (?,?,?,?,?)", ("device_enrolled", added, "graph_persist", stamp, 1))
        for removed in sorted(previous - current):
            db.execute("INSERT INTO di_changes(change_type,subject,evidence,observed,verified) VALUES (?,?,?,?,?)", ("device_removed", removed, "graph_persist", stamp, 1))
        digest = hashlib.sha256(json.dumps({"nodes": sorted(current), "edges": sorted(edge["id"] for edge in graph.get("edges") or [])}, separators=(",", ":")).encode()).hexdigest()
        db.execute("INSERT INTO di_snapshots(digest,payload,observed) VALUES (?,?,?)", (digest, json.dumps({"nodes": len(current), "edges": len(graph.get("edges") or [])}), stamp))
        db.execute("DELETE FROM di_snapshots WHERE seq <= (SELECT COALESCE(MAX(seq),0)-50 FROM di_snapshots)")
        db.commit()
    return {"digest": digest, "authority": "none"}


def dependency_graph_load(database, now=None, max_age=3600):
    stamp = _now(now)
    try:
        with closing(_dependency_sqlite(database)) as db:
            dependency_intelligence_ensure_schema(db)
            nodes = [dict(zip(("id", "node_type", "site", "label", "last_verified", "status"), row)) for row in db.execute("SELECT id,node_type,site,label,last_verified,status FROM di_nodes")]
            edges = []
            for row in db.execute("SELECT id,source,target,rel_type,direction,site,evidence_source,discovered,last_verified,confidence,verification_status,conditions,criticality,group_id,group_op,manual FROM di_edges"):
                edge = dict(zip(("id", "source", "target", "rel_type", "direction", "site", "evidence_source", "discovered", "last_verified", "confidence", "verification_status", "conditions", "criticality", "group_id", "group_op", "manual"), row))
                edge["confidence"] = canonical_confidence(edge["confidence"])
                if edge["confidence"] not in ("CONFIRMED",) and _finite(edge["last_verified"]) and stamp - edge["last_verified"] > max_age:
                    edge["confidence"] = "STALE"
                edges.append(edge)
            db.commit()
    except sqlite3.Error:
        return {"nodes": [], "edges": [], "status": "MEMORY_UNAVAILABLE", "authority": "none"}
    return {"nodes": nodes, "edges": edges, "status": "OK", "authority": "none"}


def dependency_correct(database, edge_id, action, payload=None, now=None):
    stamp = _now(now)
    if action not in ("confirm", "reject", "correct"):
        raise ValueError("Invalid correction")
    blob = json.dumps(payload or {}, sort_keys=True)
    with closing(_dependency_sqlite(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        dependency_intelligence_ensure_schema(db)
        db.execute("INSERT OR REPLACE INTO di_corrections(edge_id,action,payload,observed) VALUES (?,?,?,?)", (edge_id, action, blob, stamp))
        if action == "reject":
            db.execute("DELETE FROM di_edges WHERE id=?", (edge_id,))
        elif action == "confirm":
            db.execute("UPDATE di_edges SET confidence='CONFIRMED',verification_status='confirmed',manual=1 WHERE id=?", (edge_id,))
        db.commit()
    return {"edge_id": edge_id, "action": action, "preserved": True, "authority": "none"}


def _adjacency(graph):
    children = {}
    parents = {}
    groups = {}
    for edge in graph.get("edges") or []:
        logical = ("DEPENDS_ON", "HOSTED_ON", "RUNS_ON", "STORED_ON", "MOUNTED_FROM", "RESOLVES_VIA", "ROUTED_THROUGH", "POWERED_BY", "POWERED_BY_POE", "REQUIRES_NETWORK", "REQUIRES_DNS", "REQUIRES_STORAGE", "REQUIRES_DATABASE", "MONITORED_BY", "MANAGED_BY", "CONTROLLED_BY", "BACKED_UP_BY")
        if edge.get("rel_type") not in logical:
            continue
        if canonical_confidence(edge.get("confidence")) in ("INFERRED", "UNVERIFIED", "STALE", "CONFLICTING") and edge.get("verification_status") != "confirmed":
            # Physical adjacency, inference, and stale rows do not become logical dependencies.
            continue
        if edge.get("rel_type") == "CONNECTED_TO":
            continue
        child, parent = edge["source"], edge["target"]
        # DEPENDS_ON stored as source depends on target.
        parents.setdefault(child, []).append(edge)
        children.setdefault(parent, set()).add(child)
        if edge.get("group_id"):
            groups.setdefault(edge["group_id"], {"op": edge.get("group_op") or "OR", "members": set(), "child": child})
            groups[edge["group_id"]]["members"].add(parent)
    return children, parents, groups


def dependency_impact(graph, failed, health=None, now=None):
    stamp = _now(now)
    health = health if isinstance(health, dict) else {}
    failed_set = set(failed if isinstance(failed, (list, tuple, set)) else [failed])
    children, parents, groups = _adjacency(graph)
    affected = set(failed_set)
    unknown = set()
    redundant_ok = set()
    changed = True
    guard = 0
    nodes = {node["id"] for node in graph.get("nodes") or []} | failed_set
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
                live = []
                missing = False
                for edge in members:
                    parent = edge["target"]
                    sample = health.get(parent)
                    if parent in affected:
                        continue
                    if not isinstance(sample, dict) or sample.get("status") != "healthy" or not _finite(sample.get("sample_time")) or stamp - sample["sample_time"] > 120:
                        missing = True
                        continue
                    live.append(parent)
                if not live:
                    if missing:
                        unknown.add(child)
                    else:
                        affected.add(child)
                        changed = True
                elif any(edge["target"] in affected for edge in members):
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
    stamp = _now(now)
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
        if not isinstance(sample, dict) or not _finite(sample.get("sample_time")) or stamp - sample["sample_time"] > 120:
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
        ranked.sort(key=lambda row: CRITICALITY.index(row["level"]) if row["level"] in CRITICALITY else 99)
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


def dependency_criticality(graph, node_id):
    children, parents, _groups = _adjacency(graph)
    dependents = children.get(node_id, set())
    node = next((item for item in graph.get("nodes") or [] if item["id"] == node_id), None)
    edges = [edge for edge in graph.get("edges") or [] if edge.get("source") == node_id or edge.get("target") == node_id]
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


def dependency_refresh(database, observations=None, now=None):
    graph = dependency_discover(database, observations, now, allow_network=False)
    persisted = dependency_graph_persist(database, graph, now)
    loaded = dependency_graph_load(database, now)
    changes = []
    try:
        with closing(_dependency_sqlite(database)) as db:
            dependency_intelligence_ensure_schema(db)
            changes = [dict(zip(("change_type", "subject", "evidence", "observed", "verified"), row)) for row in db.execute("SELECT change_type,subject,evidence,observed,verified FROM di_changes ORDER BY seq DESC LIMIT 50")]
            db.commit()
    except sqlite3.Error:
        changes = []
    note = None
    enrolled = [row for row in changes if row["change_type"] == "device_enrolled" and row["verified"]]
    if enrolled:
        note = "Zistila som zmenu v evidovaných závislostiach. Aktualizácia vychádza z overených pozorovaní, nie z predpokladu."
    return {**loaded, "digest": persisted.get("digest"), "changes": changes, "note_sk": note, "authority": "none"}


def dependency_map_view(database, now=None):
    graph = dependency_graph_load(database, now)
    nodes = []
    for node in graph.get("nodes") or []:
        crit = dependency_criticality(graph, node["id"])
        nodes.append({**node, "criticality": crit["level"], "criticality_reasons": crit["reasons"]})
    return {
        "nodes": nodes,
        "edges": graph.get("edges") or [],
        "filters": ["site", "node_type", "confidence", "rel_type"],
        "what_if_questions": list(WHAT_IF_QUESTIONS),
        "status": graph.get("status"),
        "authority": "none",
        "physical_changes": False,
        "layers": LAYERS,
        "legend": {
            "GREEN": "healthy",
            "YELLOW": "degraded",
            "RED": "confirmed failure",
            "ORANGE": "dependency impacted",
            "BLUE": "recovery",
            "PURPLE": "simulation",
            "GREY": "unknown or stale",
        },
    }


def dependency_group_satisfied(op, members, health, now=None, minimum=1):
    stamp = _now(now)
    health = health if isinstance(health, dict) else {}
    live = []
    unknown = []
    for member in members or []:
        sample = health.get(member)
        if not isinstance(sample, dict) or sample.get("status") != "healthy" or not _finite(sample.get("sample_time")) or stamp - sample["sample_time"] > 120:
            unknown.append(member)
        else:
            live.append(member)
    op = "ANY_OF" if op in ("OR", "ANY_OF") else "ALL_OF" if op in ("AND", "ALL_OF") else op
    if op == "ALL_OF":
        ok = len(live) == len(list(members or [])) and not unknown
    elif op == "N_OF_M":
        ok = len(live) >= int(minimum)
    else:
        ok = bool(live)
    state = "UNKNOWN" if unknown and not ok else "SATISFIED" if ok else "UNSATISFIED"
    if ok and unknown:
        state = "DEGRADED"
    return {"op": op, "live": live, "unknown": unknown, "satisfied": ok, "state": state, "configured_is_not_healthy": True}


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
    stamp = _now(now)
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
    return {
        "kind": kind,
        "message_sk": messages.get(kind, "Vyhodnotenie používa len aktuálne dôkazy."),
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


def dependency_nl_answer(question, graph, health=None, now=None, provider_available=True):
    text = str(question or "")
    graph = graph if isinstance(graph, dict) else {"nodes": [], "edges": []}
    nodes = {node["id"]: node for node in graph.get("nodes") or []}
    answer = {
        "question": text,
        "answer_sk": "Na túto otázku nemám overený vzťah v grafe. Nič nedomýšľam.",
        "path": [],
        "evidence": [],
        "confidence": "UNVERIFIED",
        "missing": [],
        "recommendation": "Doplňte enrollment alebo potvrďte vzťah.",
        "map": "/dependency-intelligence",
        "invented": False,
        "authority": "none",
        "provider_available": bool(provider_available),
    }
    if not provider_available:
        answer["recommendation"] = "AI provider nie je dostupný. Odpoveď ostáva deterministická z uloženého grafu."
    def named(token):
        for ident, node in nodes.items():
            if token.lower() in ident.lower() or token.lower() in str(node.get("label") or "").lower():
                return ident
        return None
    if "závisí" in text.lower() or "zavisi" in text.lower():
        target = None
        for ident in nodes:
            if ident.lower() in text.lower():
                target = ident
                break
        if target:
            _children, parents, _groups = _adjacency(graph)
            deps = [edge["target"] for edge in parents.get(target, [])]
            answer.update(answer_sk="%s závisí od: %s." % (target, ", ".join(deps) if deps else "žiadnej potvrdenej závislosti"), path=deps, evidence=deps, confidence="CONFIRMED" if deps else "UNVERIFIED")
    elif "single point" in text.lower() or "spof" in text.lower() or "najkritickej" in text.lower():
        findings = dependency_spof(graph)["findings"]
        answer.update(answer_sk="Nájdené zdieľané závislosti: %s." % (", ".join(row["component"] for row in findings[:5]) or "žiadne z overeného grafu"), evidence=findings[:5], confidence="OBSERVED" if findings else "UNVERIFIED")
    elif "vypnem" in text.lower() or "vypadne" in text.lower() or "reštart" in text.lower() or "restart" in text.lower():
        target = next((ident for ident in nodes if ident.lower() in text.lower()), None)
        if target:
            impact = dependency_impact(graph, [target], health, now)
            answer.update(answer_sk="Pri výpadku %s sú priamo alebo nepriamo dotknuté: %s." % (target, ", ".join(impact["directly_affected"] + impact["indirectly_affected"]) or "žiadne overené služby"), path=impact["directly_affected"], evidence=impact, confidence="OBSERVED")
    elif "redundant" in text.lower() or "záloh" in text.lower() or "zaloh" in text.lower():
        target = next((ident for ident in nodes if ident.lower() in text.lower()), None)
        if target:
            red = dependency_redundancy(graph, target, health, now)
            answer.update(answer_sk="Redundancia %s je %s. Nakonfigurovaná záloha sa nepovažuje za funkčnú bez aktuálneho dôkazu." % (target, red["state"]), evidence=red, confidence="OBSERVED" if red["state"] != "UNKNOWN_IMPACT" else "UNVERIFIED")
    if not nodes:
        answer["missing"] = ["graph_empty"]
    return answer


def dependency_history_compare(database, earlier, later):
    with closing(_dependency_sqlite(database)) as db:
        dependency_intelligence_ensure_schema(db)
        rows = db.execute("SELECT digest,payload,observed FROM di_snapshots WHERE observed BETWEEN ? AND ? ORDER BY observed", (earlier, later)).fetchall()
        changes = db.execute("SELECT change_type,subject,evidence,observed,verified FROM di_changes WHERE observed BETWEEN ? AND ? ORDER BY observed LIMIT 200", (earlier, later)).fetchall()
    return {
        "snapshots": [{"digest": r[0], "payload": json.loads(r[1]), "observed": r[2]} for r in rows],
        "changes": [dict(zip(("change_type", "subject", "evidence", "observed", "verified"), row)) for row in changes],
        "bounded": True,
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
    stamp = _now(now)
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
    stamp = _now(now)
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

