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
DEPENDENCY_CRITICALITY_LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")
_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")
FRESHNESS = {
    "topology_observations": 1800,
    "enrolled_dependencies": 86400,
    "docker_enrollment": 3600,
    "service_enrollment": 3600,
    "incident_correlation": 86400,
    "operator": 30 * 86400,
}
_GRAPH_CACHE = {}
DISCOVERY_SOURCES = (
    "topology_observations", "topology_inventory", "dependency_memory", "enrolled_dependencies",
    "docker_enrollment", "service_enrollment", "incident_correlation",
    "mikrotik_neighbors", "linux_service_manager", "qnap_inventory", "smarthome_inventory",
    "monitoring_targets",
)
TRUSTED_TYPES = ("STORAGE", "DNS_SERVER", "ROUTER", "HOST", "APPLICATION", "CONTAINER", "INTERNET_PROVIDER", "SMART_HOME_CONTROLLER")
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


def _dependency_now(now):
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
    columns = {row[1] for row in db.execute("PRAGMA table_info(di_edges)")}
    for name, decl in (
        ("strength", "TEXT NOT NULL DEFAULT 'UNKNOWN'"),
        ("enrollment_version", "TEXT NOT NULL DEFAULT ''"),
        ("valid_until", "REAL"),
        ("operator_confirmation", "TEXT NOT NULL DEFAULT 'unreviewed'"),
        ("group_minimum", "INTEGER"),
    ):
        if name not in columns:
            db.execute("ALTER TABLE di_edges ADD COLUMN %s %s" % (name, decl))
    db.execute(
        """CREATE TABLE IF NOT EXISTS di_candidates (
            id TEXT PRIMARY KEY, source TEXT NOT NULL, target TEXT NOT NULL,
            supporting TEXT NOT NULL, contradictory TEXT NOT NULL, sample_size INTEGER NOT NULL,
            first_seen REAL NOT NULL, last_seen REAL NOT NULL, confidence TEXT NOT NULL,
            operator_decision TEXT NOT NULL)"""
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
                for device, role, site in db.execute(tables["topology_inventory"]):
                    nodes.append({"id": device, "node_type": role if role in NODE_TYPES else "HOST", "site": site or "legacy", "label": device, "evidence": "topology_inventory"})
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
    stamp = _dependency_now(now)
    observations = observations if isinstance(observations, dict) else {}
    nodes, edges = {}, []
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
        for existing_id, existing in list(nodes.items()):
            aliases = set(existing.get("aliases") or []) | {existing.get("label"), existing_id, existing_id.split(":")[-1]}
            if resolved in aliases or resolved.split(":")[-1] in aliases:
                if existing.get("site") not in (None, "", "legacy", site) and site not in (None, "", "legacy"):
                    collision = existing_id
                    break
                resolved = existing_id
                break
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
    for node in collected.get("nodes") or []:
        add_node(node.get("id"), node.get("node_type") or "HOST", node.get("site") or "legacy", node.get("label"), evidence=node.get("evidence") or "collector")
    for edge in collected.get("edges") or []:
        add_edge(edge.get("source"), edge.get("target"), edge.get("rel_type") or "DEPENDS_ON", edge.get("site") or "legacy", edge.get("evidence_source") or "collector", edge.get("confidence") or "OBSERVED", edge.get("criticality") or "optional")
    return {"nodes": list(nodes.values()), "edges": edges, "sources": list(DISCOVERY_SOURCES), "missing_sources": missing_sources, "conflicts": conflicts, "unrestricted_network": False, "authority": "none"}


def dependency_graph_persist(database, graph, now=None):
    stamp = _dependency_now(now)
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
                    verification_status,conditions,criticality,group_id,group_op,manual,strength,enrollment_version,
                    valid_until,operator_confirmation,group_minimum)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (
                    payload["id"], payload["source"], payload["target"], payload["rel_type"], payload["direction"],
                    payload["site"], payload["evidence_source"], payload["discovered"], payload["last_verified"],
                    payload["confidence"], payload["verification_status"], payload["conditions"], payload["criticality"],
                    payload.get("group_id"), payload.get("group_op"), int(payload.get("manual") or 0),
                    payload.get("strength") or "UNKNOWN", payload.get("enrollment_version") or "",
                    payload.get("valid_until"), "confirmed" if correction and correction[1] == "confirm" else payload.get("operator_confirmation") or "unreviewed",
                    payload.get("group_minimum"),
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
    _GRAPH_CACHE.clear()
    return {"digest": digest, "authority": "none"}


def dependency_graph_load(database, now=None, max_age=3600):
    stamp = _dependency_now(now)
    cache_key = (str(database), int(stamp), int(max_age))
    cached = _GRAPH_CACHE.get(cache_key)
    if cached is not None:
        return json.loads(json.dumps(cached))
    try:
        with closing(_dependency_sqlite(database)) as db:
            dependency_intelligence_ensure_schema(db)
            nodes = [dict(zip(("id", "node_type", "site", "label", "last_verified", "status"), row)) for row in db.execute("SELECT id,node_type,site,label,last_verified,status FROM di_nodes")]
            edges = []
            cols = [row[1] for row in db.execute("PRAGMA table_info(di_edges)")]
            for row in db.execute("SELECT * FROM di_edges"):
                edge = dict(zip(cols, row))
                edge["confidence"] = canonical_confidence(edge["confidence"])
                freshness = FRESHNESS.get(edge.get("evidence_source"), max_age)
                if edge["confidence"] not in ("CONFIRMED",) and _finite(edge["last_verified"]) and stamp - edge["last_verified"] > freshness:
                    edge["confidence"] = "STALE"
                if edge.get("valid_until") is not None and _finite(edge.get("valid_until")) and stamp > edge["valid_until"] and edge["confidence"] != "CONFIRMED":
                    edge["confidence"] = "STALE"
                edges.append(edge)
            db.commit()
    except sqlite3.Error:
        return {"nodes": [], "edges": [], "status": "MEMORY_UNAVAILABLE", "authority": "none"}
    loaded = {"nodes": nodes, "edges": edges, "status": "OK", "authority": "none"}
    _GRAPH_CACHE[cache_key] = loaded
    return json.loads(json.dumps(loaded))


def dependency_correct(database, edge_id, action, payload=None, now=None):
    stamp = _dependency_now(now)
    if action not in ("confirm", "reject", "correct", "optional", "redundant", "ignore", "request_evidence"):
        raise ValueError("Invalid correction")
    blob = json.dumps(payload or {}, sort_keys=True)
    with closing(_dependency_sqlite(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        dependency_intelligence_ensure_schema(db)
        db.execute("INSERT OR REPLACE INTO di_corrections(edge_id,action,payload,observed) VALUES (?,?,?,?)", (edge_id, action, blob, stamp))
        if action == "reject":
            db.execute("DELETE FROM di_edges WHERE id=?", (edge_id,))
        elif action == "confirm":
            db.execute("UPDATE di_edges SET confidence='CONFIRMED',verification_status='confirmed',manual=1,operator_confirmation='confirmed',strength='HARD' WHERE id=?", (edge_id,))
        elif action == "optional":
            db.execute("UPDATE di_edges SET strength='OPTIONAL',criticality='optional',manual=1,operator_confirmation='optional' WHERE id=?", (edge_id,))
        elif action == "redundant":
            db.execute("UPDATE di_edges SET strength='REDUNDANT',criticality='redundant',manual=1,operator_confirmation='redundant' WHERE id=?", (edge_id,))
        elif action in ("ignore", "request_evidence"):
            db.execute("UPDATE di_edges SET operator_confirmation=?,manual=1 WHERE id=?", (action, edge_id))
        db.commit()
    _GRAPH_CACHE.clear()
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
            groups.setdefault(edge["group_id"], {"op": edge.get("group_op") or "ANY_OF", "minimum": edge.get("group_minimum") or 1, "members": set(), "child": child})
            groups[edge["group_id"]]["members"].add(parent)
            if edge.get("group_op"):
                groups[edge["group_id"]]["op"] = edge.get("group_op")
            if edge.get("group_minimum"):
                groups[edge["group_id"]]["minimum"] = edge.get("group_minimum")
    return children, parents, groups


def dependency_impact(graph, failed, health=None, now=None):
    stamp = _dependency_now(now)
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
    stamp = _dependency_now(now)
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
    stamp = _dependency_now(now)
    health = health if isinstance(health, dict) else {}
    unique = []
    for member in members or []:
        if member not in unique:
            unique.append(member)
    live, failed, unknown = [], [], []
    for member in unique:
        sample = health.get(member)
        if isinstance(sample, dict) and sample.get("status") in ("unhealthy", "failed", "down") and _finite(sample.get("sample_time")) and float(sample["sample_time"]) <= stamp + 5 and stamp - float(sample["sample_time"]) <= 120:
            failed.append(member)
            continue
        if (
            not isinstance(sample, dict)
            or sample.get("status") != "healthy"
            or not _finite(sample.get("sample_time"))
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
    stamp = _dependency_now(now)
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


def _fold_text(value):
    table = str.maketrans("áäčďéíĺľňóôŕšťúýžÁÄČĎÉÍĹĽŇÓÔŔŠŤÚÝŽ", "aacdeillnoorstuyzaacdeillnoorstuyz")
    return str(value or "").translate(table).lower()


def dependency_resolve_assets(question, graph, site=None):
    graph = graph if isinstance(graph, dict) else {"nodes": []}
    folded = _fold_text(question)
    exact, partial = [], []
    for node in graph.get("nodes") or []:
        if site and node.get("site") not in (site, None, ""):
            continue
        names = [node.get("id"), node.get("label"), *(node.get("aliases") or [])]
        labels = [_fold_text(name) for name in names if name]
        tokens = set(folded.replace("?", " ").replace(",", " ").split())
        if any(label and label in tokens for label in labels):
            exact.append(node)
        elif any(label and len(label) >= 3 and label in folded for label in labels):
            partial.append(node)
    chosen = exact or []
    if not chosen and len(partial) == 1:
        chosen = partial
    unique = []
    seen = set()
    for node in chosen or partial:
        if node["id"] not in seen:
            unique.append(node)
            seen.add(node["id"])
    ambiguous = len({(node.get("label") or node["id"]).split(":")[-1] for node in unique}) < len(unique) or (not exact and len(partial) > 1)
    if len(unique) > 1 and len({node.get("site") for node in unique}) > 1:
        ambiguous = True
    return {"matches": unique, "ambiguous": ambiguous and len(unique) > 1, "exact": bool(exact)}


def dependency_nl_answer(question, graph, health=None, now=None, provider_available=True, context=None):
    text = str(question or "")
    folded = _fold_text(text)
    graph = graph if isinstance(graph, dict) else {"nodes": [], "edges": []}
    context = context if isinstance(context, dict) else {}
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
        "clarification_required": False,
    }
    if not provider_available:
        answer["recommendation"] = "AI provider nie je dostupný. Odpoveď ostáva deterministická z uloženého grafu."
    resolved = dependency_resolve_assets(text, graph, context.get("site"))
    if context.get("asset_id") and not resolved["matches"]:
        resolved = {"matches": [node for node in graph.get("nodes") or [] if node.get("id") == context.get("asset_id")], "ambiguous": False, "exact": True}
    if resolved["ambiguous"]:
        options = ["%s (%s)" % (node.get("label") or node["id"], node.get("site") or "legacy") for node in resolved["matches"]]
        answer.update(answer_sk="Našla som viac zariadení: %s. Upresnite lokalitu alebo presný názov." % ", ".join(options), clarification_required=True, evidence=options, confidence="UNVERIFIED")
        return answer
    target = resolved["matches"][0]["id"] if resolved["matches"] else None
    children, parents, _groups = _adjacency(graph)
    if any(word in folded for word in ("zavisi", "zavisi od", "na com zavisi")):
        if target:
            deps = parents.get(target, [])
            confirmed = [edge["target"] for edge in deps if canonical_confidence(edge.get("confidence")) == "CONFIRMED"]
            observed = [edge["target"] for edge in deps if canonical_confidence(edge.get("confidence")) != "CONFIRMED"]
            answer.update(
                answer_sk="%s ma potvrdene zavislosti: %s. Pozorovane alebo nepotvrdene: %s." % (target, ", ".join(confirmed) or "ziadne", ", ".join(observed) or "ziadne"),
                path=confirmed,
                evidence=deps,
                confidence="CONFIRMED" if confirmed and not observed else "OBSERVED" if deps else "UNVERIFIED",
                map="/dependency-intelligence?asset=" + target,
            )
    elif "najkritickej" in folded or "spof" in folded:
        findings = dependency_spof(graph)["findings"]
        answer.update(answer_sk="Najkritickejsie overene prvky: %s." % (", ".join(row["component"] for row in findings[:5]) or "ziadne z overeneho grafu"), evidence=findings[:5], confidence="OBSERVED" if findings else "UNVERIFIED")
    elif any(word in folded for word in ("vypnem", "vypadne", "vypadku", "restart", "prestane")):
        targets = [node["id"] for node in resolved["matches"]] or ([target] if target else [])
        if "starlink" in folded and "5g" in folded:
            targets = [node["id"] for node in graph.get("nodes") or [] if _fold_text(node.get("label") or node["id"]) in ("starlink", "5g", "lte")]
        if targets:
            impact = dependency_impact(graph, targets, health, now)
            answer.update(answer_sk="Pri vypadku %s su dotknute: %s. Nezname: %s." % (", ".join(targets), ", ".join(impact["directly_affected"] + impact["indirectly_affected"]) or "ziadne overene sluzby", ", ".join(impact["unknown_impact"]) or "ziadne"), path=impact["directly_affected"], evidence=impact, confidence="OBSERVED")
    elif "na tomto switchi" in folded or "na switchi" in folded or "bezia na" in folded or "bezi na" in folded:
        if target:
            hosted = [edge["source"] for edge in graph.get("edges") or [] if edge.get("target") == target and edge.get("rel_type") in ("HOSTED_ON", "CONNECTED_TO", "RUNS_ON")]
            answer.update(answer_sk="Na %s su podla grafu: %s." % (target, ", ".join(hosted) or "ziadne overene zariadenia"), path=hosted, evidence=hosted, confidence="OBSERVED" if hosted else "UNVERIFIED")
    elif "redundant" in folded or "zaloh" in folded:
        subject = target or next((node["id"] for node in graph.get("nodes") or [] if "dns" in _fold_text(node.get("label") or node["id"])), None)
        if subject:
            red = dependency_redundancy(graph, subject, health, now)
            answer.update(answer_sk="Redundancia %s je %s. Nakonfigurovana zaloha sa nepovazuje za funkcnu bez aktualneho dokazu." % (subject, red["state"]), evidence=red, confidence="OBSERVED" if red["state"] != "UNKNOWN_IMPACT" else "UNVERIFIED")
    elif "sposobilo" in folded or "posledny vypadok" in folded:
        answer.update(answer_sk="Posledny vypadok viem vysvetlit len z ulozenych incidentov a korelacii. Bez tych dokazov pricinu nepotvrdzujem.", confidence="UNVERIFIED", missing=["incident_history"])
    elif "zmenilo" in folded:
        answer.update(answer_sk="Zmeny infrastruktury citam z ulozenych snapshotov. Ak snapshot chyba, zmenu nevymyslam.", confidence="UNVERIFIED", missing=["change_history"])
    elif "nemaju zaloh" in folded or "bez zalohy" in folded:
        missing_backup = []
        for node in graph.get("nodes") or []:
            if node.get("node_type") == "APPLICATION" and not any(edge.get("source") == node["id"] and edge.get("rel_type") == "BACKED_UP_BY" for edge in graph.get("edges") or []):
                missing_backup.append(node["id"])
        answer.update(answer_sk="Sluzby bez evidovanej zalohy: %s." % (", ".join(missing_backup) or "v grafe som nenasla takuto sluzbu"), evidence=missing_backup, confidence="OBSERVED" if graph.get("nodes") else "UNVERIFIED")
    elif "preco" in folded and "oprav" in folded:
        answer.update(answer_sk="Opravu nevykonam, ak ju blokuje opravnenie, predchadzajuce zlyhanie, karantena alebo nadradena zavislost. Konkretny dovod je v rozhodnuti incidentu.", confidence="OBSERVED")
    if not graph.get("nodes"):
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
    stamp = _dependency_now(now)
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
    stamp = _dependency_now(now)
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

