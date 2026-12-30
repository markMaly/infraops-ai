"""SQLite persistence for dependency nodes, edges, and topology history."""
import hashlib
import json
import sqlite3
from contextlib import closing

from resolver.domain.contracts.observation_clock import finite_measurement, observation_time
from resolver.domain.dependencies.model import FRESHNESS, canonical_confidence

_GRAPH_CACHE = {}

def open_dependency_database(database):
    return _dependency_sqlite(database)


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

def dependency_graph_persist(database, graph, now=None):
    stamp = observation_time(now)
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
    stamp = observation_time(now)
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
                if edge["confidence"] not in ("CONFIRMED",) and finite_measurement(edge["last_verified"]) and stamp - edge["last_verified"] > freshness:
                    edge["confidence"] = "STALE"
                if edge.get("valid_until") is not None and finite_measurement(edge.get("valid_until")) and stamp > edge["valid_until"] and edge["confidence"] != "CONFIRMED":
                    edge["confidence"] = "STALE"
                edges.append(edge)
            db.commit()
    except sqlite3.Error:
        return {"nodes": [], "edges": [], "status": "MEMORY_UNAVAILABLE", "authority": "none"}
    loaded = {"nodes": nodes, "edges": edges, "status": "OK", "authority": "none"}
    _GRAPH_CACHE[cache_key] = loaded
    return json.loads(json.dumps(loaded))

def dependency_correct(database, edge_id, action, payload=None, now=None):
    stamp = observation_time(now)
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


from resolver.application.ports.dependency_graph import bind_dependency_graph

bind_dependency_graph(
    dependency_graph_persist=dependency_graph_persist,
    dependency_graph_load=dependency_graph_load,
    dependency_intelligence_ensure_schema=dependency_intelligence_ensure_schema,
    open_dependency_database=_dependency_sqlite,
)
