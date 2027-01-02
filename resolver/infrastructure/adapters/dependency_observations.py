"""Authorized dependency observation collection. No unrestricted discovery."""
import json
import os
import sqlite3
from contextlib import closing

from resolver.domain.contracts.observation_clock import finite_measurement, observation_time
from resolver.domain.dependencies.model import (
    CONFIDENCE,
    CRITICALITY_KINDS,
    DISCOVERY_SOURCES,
    FRESHNESS,
    NODE_TYPES,
    REL_TYPES,
    TRUSTED_TYPES,
    _ID,
    _edge_id,
    canonical_confidence,
    canonical_relation,
)
from resolver.infrastructure.persistence.dependency_graph import _dependency_sqlite, dependency_graph_load, dependency_graph_persist, dependency_intelligence_ensure_schema

def _call_existing(name):
    fn = globals().get(name)
    if callable(fn):
        return fn
    return None

def _isolated_lab_collectors_allowed():
    markers = {(os.environ.get(name) or "").strip().lower() for name in ("INFRAOPS_DEPLOYMENT", "INFRAOPS_ENV")} - {""}
    if markers & {"production", "prod", "live"}:
        return False
    if (os.environ.get("INFRAOPS_ISOLATED_LAB") or "").strip() == "1":
        return bool(markers) and markers <= {"test", "testing", "lab"}
    return bool(markers) and markers <= {"test", "testing", "lab"} and (os.environ.get("INFRAOPS_DEPENDENCY_COLLECTORS") or "").strip() == "1"


def dependency_collect_isolated_lab(observations=None):
    """Run existing collectors only in an isolated test or lab deployment."""
    observations = observations if isinstance(observations, dict) else {}
    if not _isolated_lab_collectors_allowed():
        return {"nodes": [], "edges": [], "missing": [{"source": "isolated_lab_collectors", "reason": "collector_discovery_not_enabled"}], "collector_status": "not_enabled", "network_access": False}
    collector = globals().get("discovery_live_collectors")
    if not callable(collector):
        try:
            from resolver.network_collectors import discovery_live_collectors as collector
        except Exception:
            collector = None
    if not callable(collector):
        return {"nodes": [], "edges": [], "missing": [{"source": "isolated_lab_collectors", "reason": "collector_unavailable"}], "collector_status": "unavailable", "network_access": False}
    try:
        payload = collector()
    except Exception:
        return {"nodes": [], "edges": [], "missing": [{"source": "isolated_lab_collectors", "reason": "collector_failed"}], "collector_status": "unavailable", "network_access": False}
    nodes, edges = [], []
    for device in ((payload.get("snmp") or {}).get("devices") or []):
        if not isinstance(device, dict):
            continue
        ident = device.get("device_id") or device.get("sys_name") or device.get("id")
        if ident:
            nodes.append({"id": ident, "node_type": "HOST", "site": device.get("site") or "legacy", "label": ident, "evidence": "isolated_lab_snmp"})
    for entry in ((payload.get("arp") or {}).get("entries") or []):
        if not isinstance(entry, dict):
            continue
        device = entry.get("device_id")
        peer = entry.get("ip") or entry.get("mac")
        site = entry.get("site") or "legacy"
        if device:
            nodes.append({"id": device, "node_type": "HOST", "site": site, "label": device, "evidence": "isolated_lab_neighbors"})
        if device and peer:
            peer_id = str(peer)[:128]
            nodes.append({"id": peer_id, "node_type": "HOST", "site": site, "label": peer_id, "evidence": "isolated_lab_neighbors"})
            edges.append({"source": device, "target": peer_id, "rel_type": "CONNECTED_TO", "site": site, "evidence_source": "topology_observations", "confidence": "OBSERVED", "criticality": "optional"})
    for row in ((payload.get("arp") or {}).get("observations") or []):
        if not isinstance(row, dict):
            continue
        device = row.get("device_id") or row.get("device")
        peer = row.get("peer") or row.get("address") or row.get("mac-address") or row.get("mac")
        if not peer and row.get("source") in ("lldp", "cdp"):
            identity = row.get("identity")
            if isinstance(identity, str) and _ID.fullmatch(identity.strip()):
                peer = identity.strip()
        site = row.get("site") or "legacy"
        if device:
            nodes.append({"id": device, "node_type": "SWITCH" if row.get("source") in ("lldp", "cdp") else "HOST", "site": site, "label": device, "evidence": "isolated_lab_neighbors"})
        if device and peer and str(peer) != str(device):
            peer_id = str(peer)[:128]
            nodes.append({"id": peer_id, "node_type": "HOST", "site": site, "label": peer_id, "evidence": "isolated_lab_neighbors"})
            edges.append({"source": device, "target": peer_id, "rel_type": "CONNECTED_TO", "site": site, "evidence_source": "topology_observations", "confidence": "OBSERVED", "criticality": "optional"})
    status = payload.get("collector_status") or "unknown"
    missing = []
    if status in ("not_configured", "unavailable", "unknown") and not nodes:
        missing.append({"source": "isolated_lab_collectors", "reason": status, "required_enrollment": "collector targets"})
    return {
        "nodes": nodes,
        "edges": edges,
        "missing": missing,
        "collector_status": status,
        "invented_data": bool(payload.get("invented_data")),
        "live_production_evidence": False,
        "network_access": False,
    }


def dependency_collect_authorized_sources(database, observations=None):
    """Read already-authorized local inventories. Never opens new network access."""
    observations = observations if isinstance(observations, dict) else {}
    nodes, edges, missing = [], [], []
    tables = {
        "topology_inventory": "SELECT device,role,site FROM topology_inventory LIMIT 200",
        "dependency_memory": "SELECT source,target,relation,site FROM dependency_memory LIMIT 200",
        "monitoring_targets": "SELECT target,kind,site FROM monitoring_targets LIMIT 200",
    }
    try:
        with closing(_dependency_sqlite(database)) as db:
            present = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "topology_inventory" in present:
                columns = {row[1] for row in db.execute("PRAGMA table_info(topology_inventory)")}
                if {"device", "role", "site"} <= columns:
                    for device, role, site in db.execute("SELECT device,role,site FROM topology_inventory LIMIT 200"):
                        nodes.append({"id": device, "node_type": role if role in NODE_TYPES else "HOST", "site": site or "legacy", "label": device, "evidence": "topology_inventory"})
                else:
                    for (device,) in db.execute("SELECT DISTINCT device FROM topology_inventory LIMIT 200"):
                        nodes.append({"id": device, "node_type": "HOST", "site": "legacy", "label": device, "evidence": "topology_inventory"})
            else:
                missing.append({"source": "topology_inventory", "reason": "table_absent", "required_enrollment": "topology inventory"})
            if "dependency_memory" in present:
                for source, target, relation, site in db.execute(tables["dependency_memory"]):
                    edges.append({"source": source, "target": target, "rel_type": relation or "DEPENDS_ON", "site": site or "legacy", "evidence_source": "dependency_memory", "confidence": "OBSERVED"})
            else:
                missing.append({"source": "dependency_memory", "reason": "table_absent"})
            if "monitoring_targets" in present:
                for target, kind, site in db.execute(tables["monitoring_targets"]):
                    nodes.append({"id": target, "node_type": "MONITORING_SERVICE" if kind == "monitor" else "APPLICATION", "site": site or "legacy", "label": target, "evidence": "monitoring_targets"})
            else:
                missing.append({"source": "monitoring_targets", "reason": "integration_unavailable", "required_enrollment": "monitoring target inventory"})
            stored = (
                ("qnap_storage_latest", "SELECT device FROM qnap_storage_latest LIMIT 40", "STORAGE", "qnap_inventory"),
                ("mikrotik_router_health_latest", "SELECT device FROM mikrotik_router_health_latest LIMIT 40", "ROUTER", "mikrotik_neighbors"),
                ("watchdog_state", "SELECT service FROM watchdog_state LIMIT 40", "APPLICATION", "linux_service_manager"),
                ("smarthome_dependency_latest", "SELECT site FROM smarthome_dependency_latest LIMIT 20", "SMART_HOME_CONTROLLER", "smarthome_inventory"),
            )
            for table, query, node_type, source in stored:
                if table not in present:
                    missing.append({"source": source, "reason": "stored_evidence_absent", "table": table})
                    continue
                for (ident,) in db.execute(query):
                    if ident:
                        nodes.append({"id": ident, "node_type": node_type, "site": "legacy", "label": ident, "evidence": source})
    except sqlite3.Error:
        missing.append({"source": "local_inventory", "reason": "database_unavailable"})
    for key, source in (
        ("mikrotik_neighbors", "mikrotik_neighbors"),
        ("linux_services", "linux_service_manager"),
        ("qnap_inventory", "qnap_inventory"),
        ("smarthome_inventory", "smarthome_inventory"),
    ):
        rows = observations.get(key)
        if rows is None:
            if any(node.get("evidence") == source for node in nodes):
                continue
            missing.append({"source": source, "reason": "observation_not_supplied", "required_enrollment": source})
            continue
        if not isinstance(rows, list):
            missing.append({"source": source, "reason": "observation_invalid"})
            continue
        for row in rows[:64]:
            if not isinstance(row, dict):
                continue
            if row.get("device"):
                nodes.append({"id": row.get("device"), "node_type": row.get("node_type") or "HOST", "site": row.get("site") or "legacy", "label": row.get("device"), "evidence": source})
            if row.get("peer") and row.get("device"):
                edges.append({"source": row["device"], "target": row["peer"], "rel_type": row.get("rel_type") or "CONNECTED_TO", "site": row.get("site") or "legacy", "evidence_source": source, "confidence": "OBSERVED", "criticality": "optional"})
    return {"nodes": nodes, "edges": edges, "missing": missing, "network_access": False}

def dependency_discover(database, observations=None, now=None, allow_network=False):
    """Project already collected enrolled evidence. Unrestricted discovery is refused."""
    if allow_network:
        raise ValueError("Unrestricted network discovery is not permitted")
    stamp = observation_time(now)
    observations = observations if isinstance(observations, dict) else {}
    nodes, edges = {}, []
    # Preserve the first matching node in discovery order, including display aliases.
    first_alias = {}

    def index_node(key, node):
        for alias in (key, key.split(":")[-1], node.get("label"), *(node.get("aliases") or [])):
            if isinstance(alias, str):
                first_alias.setdefault(alias, (len(first_alias), key))

    conflicts = []
    missing_sources = []

    def asset_id(site, name):
        name = str(name or "")
        site = str(site or "")
        if site and site != "legacy" and ":" not in name:
            ident = "%s:%s" % (site, name)
        else:
            ident = name
        return ident if _ID.fullmatch(ident) else None

    def rekey(old, new):
        if old == new or old not in nodes:
            return
        node = nodes.pop(old)
        node["id"] = new
        nodes[new] = node
        first_alias.clear()
        for key, current in nodes.items():
            index_node(key, current)
        for edge in edges:
            if edge["source"] == old:
                edge["source"] = new
            if edge["target"] == old:
                edge["target"] = new
            edge["id"] = _edge_id(edge["source"], edge["target"], edge["rel_type"], edge["site"])

    def add_node(ident, node_type, site, label=None, evidence="observation"):
        site = site or "legacy"
        resolved = str(ident or "")
        if not isinstance(resolved, str) or not _ID.fullmatch(resolved):
            return None
        if node_type not in NODE_TYPES:
            node_type = "HOST"
        collision = None
        matches = [first_alias[key] for key in (resolved, resolved.split(":")[-1]) if key in first_alias]
        if matches:
            _, existing_id = min(matches)
            if nodes[existing_id].get("site") not in (None, "", "legacy", site) and site not in (None, "", "legacy"):
                collision = existing_id
            else:
                resolved = existing_id
        if collision:
            qualified_existing = asset_id(nodes[collision]["site"], collision.split(":")[-1]) or collision
            rekey(collision, qualified_existing)
            resolved = asset_id(site, resolved.split(":")[-1]) or resolved
        previous = nodes.get(resolved)
        if previous:
            merged_type = previous["node_type"]
            merged_site = previous["site"]
            if previous.get("site") in (None, "", "legacy") and site not in (None, "", "legacy"):
                merged_site = site
            elif site not in (None, "", "legacy") and previous.get("site") not in (None, "", "legacy", site):
                conflicts.append({"id": resolved, "field": "site", "kept": previous.get("site"), "observed": site, "evidence": evidence})
            if node_type == "SWITCH" and previous.get("node_type") in TRUSTED_TYPES and evidence in ("lldp", "cdp", "fdb", "topology_observations"):
                conflicts.append({"id": resolved, "field": "node_type", "kept": previous.get("node_type"), "observed": node_type, "evidence": evidence})
            elif previous.get("node_type") in (None, "", "HOST") and node_type not in (None, "", "HOST"):
                merged_type = node_type
            elif node_type not in (None, "", previous.get("node_type"), "HOST") and previous.get("node_type") not in ("HOST",):
                conflicts.append({"id": resolved, "field": "node_type", "kept": previous.get("node_type"), "observed": node_type, "evidence": evidence})
            nodes[resolved] = {**previous, "node_type": merged_type, "site": merged_site, "label": previous.get("label") or label or resolved, "last_verified": stamp, "conflicts": conflicts[-3:]}
            return resolved
        nodes[resolved] = {"id": resolved, "node_type": node_type, "site": site, "label": label or ident, "last_verified": stamp, "status": "observed", "aliases": [ident]}
        index_node(resolved, nodes[resolved])
        return resolved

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
            "strength": "REDUNDANT" if criticality == "redundant" else "OPTIONAL" if criticality == "optional" else "HARD" if confidence == "CONFIRMED" else "UNKNOWN",
            "enrollment_version": observations.get("enrollment_version") or "",
            "valid_until": stamp + FRESHNESS.get(evidence, 3600),
            "operator_confirmation": "unreviewed",
        })

    enrolled = observations.get("dependencies")
    if enrolled is None:
        try:
            enrolled = json.loads(os.environ.get("INFRAOPS_DEPENDENCIES", "{}"))
        except (TypeError, ValueError):
            enrolled = {}
    if isinstance(enrolled, dict):
        for device, parents in enrolled.items():
            site = observations.get("sites", {}).get(device, "legacy")
            child = add_node(device, observations.get("node_types", {}).get(device, "HOST"), site, evidence="enrolled_dependencies")
            if isinstance(parents, list):
                for parent in parents:
                    parent_site = observations.get("sites", {}).get(parent, site)
                    parent_id = add_node(parent, observations.get("node_types", {}).get(parent, "HOST"), parent_site, evidence="enrolled_dependencies")
                    if child and parent_id:
                        add_edge(child, parent_id, "DEPENDS_ON", site, "enrolled_dependencies", "CONFIRMED")

    groups = observations.get("redundant")
    if groups is None:
        try:
            groups = json.loads(os.environ.get("INFRAOPS_REDUNDANT_DEPENDENCIES", "{}"))
        except (TypeError, ValueError):
            groups = {}
    if isinstance(groups, dict):
        for device, entries in groups.items():
            site = observations.get("sites", {}).get(device, "legacy")
            child = add_node(device, "APPLICATION", site, evidence="enrolled_dependencies")
            if not isinstance(entries, list):
                continue
            for index, entry in enumerate(entries):
                members = entry.get("members") if isinstance(entry, dict) else None
                if not isinstance(members, list):
                    continue
                op = str((entry or {}).get("op") or (entry or {}).get("group_op") or "ANY_OF").upper()
                if op in ("OR",):
                    op = "ANY_OF"
                if op in ("AND",):
                    op = "ALL_OF"
                minimum = entry.get("minimum") if isinstance(entry, dict) else 1
                if op not in ("ALL_OF", "ANY_OF", "N_OF_M"):
                    conflicts.append({"id": device, "field": "group_op", "observed": op, "evidence": "invalid_group"})
                    continue
                unique_members = []
                for member in members:
                    if member not in unique_members:
                        unique_members.append(member)
                if op == "N_OF_M" and (type(minimum) is not int or minimum < 1 or minimum > len(unique_members)):
                    conflicts.append({"id": device, "field": "minimum", "observed": minimum, "evidence": "impossible_group"})
                    continue
                group_id = "%s:%s:%s" % (site, device, index)
                for member in unique_members:
                    member_id = add_node(member, "HOST", observations.get("sites", {}).get(member, site), evidence="enrolled_dependencies")
                    if child and member_id:
                        add_edge(child, member_id, "DEPENDS_ON", site, "enrolled_dependencies", "CONFIRMED", "redundant", group_id, op)
                        if edges:
                            edges[-1]["group_minimum"] = minimum if op == "N_OF_M" else (len(unique_members) if op == "ALL_OF" else 1)

    topo_rows = observations.get("topology_observations")
    if topo_rows is None:
        try:
            with closing(_dependency_sqlite(database)) as db:
                from resolver.topology_memory import ensure_topology_observation_schema, topology_neighbor_table
                ensure_topology_observation_schema(database)
                table = topology_neighbor_table(db)
                if table:
                    topo_rows = db.execute("SELECT device,relation,peer,source,observed FROM %s ORDER BY observed DESC LIMIT 500" % table).fetchall()
                else:
                    topo_rows = []
        except sqlite3.Error:
            topo_rows = []
    for row in topo_rows or []:
        if isinstance(row, dict):
            device, relation, peer, source, observed = row.get("device"), row.get("relation"), row.get("peer"), row.get("source"), row.get("observed")
        else:
            device, relation, peer, source, observed = row[:5]
        if not finite_measurement(observed) or stamp - float(observed) > 3600:
            continue
        device_site = observations.get("sites", {}).get(str(device), "legacy")
        peer_name = str(peer)[:128] if _ID.fullmatch(str(peer)[:128] or "x") else "peer"
        # LLDP participation is adjacency evidence, not a device-type or site classification.
        left = add_node(str(device), observations.get("node_types", {}).get(str(device), "HOST"), device_site, evidence=str(source or "topology_observations"))
        right = add_node(peer_name, observations.get("node_types", {}).get(peer_name, "HOST"), observations.get("sites", {}).get(peer_name, device_site), evidence=str(source or "topology_observations"))
        # Observed adjacency is not a confirmed dependency.
        if left and right:
            add_edge(left, right, "CONNECTED_TO", device_site, "topology_observations", "OBSERVED", "optional")

    for env_name, rel, node_type in (
        ("INFRAOPS_DOCKER_RECOVERY_ENROLLMENT", "HOSTED_ON", "CONTAINER"),
        ("INFRAOPS_SERVICE_RECOVERY_ENROLLMENT", "RUNS_ON", "APPLICATION"),
    ):
        if observations.get(env_name) is None and env_name not in observations:
            try:
                enrolled_rows = json.loads(os.environ.get(env_name, "[]"))
            except (TypeError, ValueError):
                enrolled_rows = []
        else:
            enrolled_rows = observations.get(env_name) or []
        if isinstance(enrolled_rows, list):
            for row in enrolled_rows[:64]:
                if not isinstance(row, dict):
                    continue
                ident = row.get("service") or row.get("device") or row.get("id")
                host = row.get("device") or row.get("host")
                site = row.get("site") or row.get("site_id") or "legacy"
                if isinstance(ident, str) and isinstance(host, str) and ident != host:
                    child = add_node(ident, node_type, site, evidence="enrollment")
                    parent = add_node(host, "HOST", site, evidence="enrollment")
                    if child and parent:
                        add_edge(child, parent, rel, site, "docker_enrollment" if "DOCKER" in env_name else "service_enrollment", "CONFIRMED")

    extra_nodes = observations.get("nodes") or []
    for node in extra_nodes:
        if isinstance(node, dict):
            add_node(node.get("id"), node.get("node_type") or "HOST", node.get("site") or "legacy", node.get("label"), evidence="operator")
    extra_edges = observations.get("edges") or []
    for edge in extra_edges:
        if isinstance(edge, dict):
            site = edge.get("site") or "legacy"
            source = edge.get("source")
            target = edge.get("target")
            add_edge(
                source, target, edge.get("rel_type") or "DEPENDS_ON",
                site, edge.get("evidence_source") or "operator",
                edge.get("confidence") or "UNKNOWN", edge.get("criticality") or "mandatory",
                edge.get("group_id"), edge.get("group_op"),
            )
    collected = dependency_collect_authorized_sources(database, observations)
    missing_sources.extend(collected.get("missing") or [])
    lab = dependency_collect_isolated_lab(observations)
    missing_sources.extend(lab.get("missing") or [])
    for node in (collected.get("nodes") or []) + (lab.get("nodes") or []):
        add_node(node.get("id"), node.get("node_type") or "HOST", node.get("site") or "legacy", node.get("label"), evidence=node.get("evidence") or "collector")
    for edge in (collected.get("edges") or []) + (lab.get("edges") or []):
        add_edge(edge.get("source"), edge.get("target"), edge.get("rel_type") or "DEPENDS_ON", edge.get("site") or "legacy", edge.get("evidence_source") or "collector", edge.get("confidence") or "OBSERVED", edge.get("criticality") or "optional")
    return {"nodes": list(nodes.values()), "edges": edges, "sources": list(DISCOVERY_SOURCES), "missing_sources": missing_sources, "conflicts": conflicts, "unrestricted_network": False, "isolated_lab_collectors": lab.get("collector_status"), "authority": "none"}


from resolver.application.ports.dependency_graph import bind_dependency_graph
from resolver.domain.dependencies.evaluation import dependency_impact, dependency_unified_decision

bind_dependency_graph(
    dependency_discover=dependency_discover,
    dependency_impact=dependency_impact,
    dependency_unified_decision=dependency_unified_decision,
)
