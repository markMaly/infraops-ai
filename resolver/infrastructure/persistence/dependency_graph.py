"""SQLite persistence for dependency nodes, edges, and topology history."""
import hashlib
import json
import sqlite3
from contextlib import closing

from resolver.domain.contracts.observation_clock import finite_measurement, observation_time
from resolver.domain.dependencies.model import FRESHNESS, canonical_confidence



def open_dependency_database(database):
    return _dependency_sqlite(database)


def _dependency_sqlite(database):
    db = sqlite3.connect(database, timeout=5)
    db.execute("PRAGMA busy_timeout=5000")
    return db

_DEPENDENCY_SCHEMA_READY = set()


def dependency_intelligence_ensure_schema(db):
    row = db.execute("PRAGMA database_list").fetchone()
    path = row[2] if row and len(row) > 2 else ""
    if path and path in _DEPENDENCY_SCHEMA_READY:
        # Schema setup can run inside a caller transaction. A later rollback
        # drops those tables, so a cached path is not proof they still exist.
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='di_health'").fetchone():
            return
        _DEPENDENCY_SCHEMA_READY.discard(path)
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
    candidate_cols = {row[1] for row in db.execute("PRAGMA table_info(di_candidates)")}
    if "site" not in candidate_cols:
        db.execute("ALTER TABLE di_candidates ADD COLUMN site TEXT NOT NULL DEFAULT 'legacy'")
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
    db.execute(
        """CREATE TABLE IF NOT EXISTS di_health (
            asset TEXT PRIMARY KEY, site TEXT NOT NULL, status TEXT NOT NULL, source TEXT NOT NULL,
            sample_time REAL, last_success REAL, enrollment TEXT, confidence TEXT NOT NULL,
            freshness TEXT NOT NULL, reason TEXT, graph_revision TEXT, observed REAL NOT NULL)"""
    )
    db.execute(
        """CREATE TABLE IF NOT EXISTS di_refresh_meta (
            key TEXT PRIMARY KEY, value TEXT NOT NULL)"""
    )
    if path:
        _DEPENDENCY_SCHEMA_READY.add(path)

def _dependency_insert_rows(db, statement, rows):
    """Batch bound values within SQLite's parameter limit and the caller's transaction."""
    if not rows:
        return
    width = len(rows[0])
    limit = db.getlimit(sqlite3.SQLITE_LIMIT_VARIABLE_NUMBER) if hasattr(db, "getlimit") else 999
    size = max(1, min(999, limit) // width)
    placeholders = "(" + ",".join(["?"] * width) + ")"
    for start in range(0, len(rows), size):
        batch = rows[start:start + size]
        db.execute(statement + " VALUES " + ",".join([placeholders] * len(batch)),
                   [value for row in batch for value in row])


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
        node_rows = [
            (node["id"], node["node_type"], node["site"], node["label"], node.get("last_verified") or stamp, node.get("status") or "observed")
            for node in graph.get("nodes") or []
        ]
        if node_rows:
            _dependency_insert_rows(
                db, "INSERT OR REPLACE INTO di_nodes(id,node_type,site,label,last_verified,status)",
                node_rows,
            )
        edge_rows = []
        for edge in graph.get("edges") or []:
            correction = corrections.get(edge["id"])
            if correction and correction[1] == "reject":
                continue
            payload = edge
            if correction and correction[1] in ("confirm", "correct"):
                saved = json.loads(correction[2])
                payload = {**edge, **saved, "manual": 1, "confidence": "CONFIRMED" if correction[1] == "confirm" else saved.get("confidence", edge["confidence"])}
            edge_rows.append((
                payload["id"], payload["source"], payload["target"], payload["rel_type"], payload["direction"],
                payload["site"], payload["evidence_source"], payload["discovered"], payload["last_verified"],
                payload["confidence"], payload["verification_status"], payload["conditions"], payload["criticality"],
                payload.get("group_id"), payload.get("group_op"), int(payload.get("manual") or 0),
                payload.get("strength") or "UNKNOWN", payload.get("enrollment_version") or "",
                payload.get("valid_until"), "confirmed" if correction and correction[1] == "confirm" else payload.get("operator_confirmation") or "unreviewed",
                payload.get("group_minimum"),
            ))
        if edge_rows:
            _dependency_insert_rows(
                db, """INSERT OR REPLACE INTO di_edges(
                    id,source,target,rel_type,direction,site,evidence_source,discovered,last_verified,confidence,
                    verification_status,conditions,criticality,group_id,group_op,manual,strength,enrollment_version,
                    valid_until,operator_confirmation,group_minimum)""",
                edge_rows,
            )
        current = {node["id"] for node in graph.get("nodes") or []}
        change_rows = [("device_enrolled", added, "graph_persist", stamp, 1) for added in sorted(current - previous)]
        change_rows.extend(("device_removed", removed, "graph_persist", stamp, 1) for removed in sorted(previous - current))
        if change_rows:
            _dependency_insert_rows(db, "INSERT INTO di_changes(change_type,subject,evidence,observed,verified)", change_rows)
        digest = hashlib.sha256(json.dumps({"nodes": sorted(current), "edges": sorted(edge["id"] for edge in graph.get("edges") or [])}, separators=(",", ":")).encode()).hexdigest()
        db.execute("INSERT INTO di_snapshots(digest,payload,observed) VALUES (?,?,?)", (digest, json.dumps({"nodes": len(current), "edges": len(graph.get("edges") or [])}), stamp))
        db.execute("DELETE FROM di_snapshots WHERE seq <= (SELECT COALESCE(MAX(seq),0)-50 FROM di_snapshots)")
        db.commit()
    return {"digest": digest, "authority": "none"}

def dependency_graph_load(database, now=None, max_age=3600):
    stamp = observation_time(now)
    try:
        with closing(_dependency_sqlite(database)) as db:
            dependency_intelligence_ensure_schema(db)
            # Keep the topology and its revision in one SQLite read snapshot.
            db.execute("BEGIN")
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
            row = db.execute("SELECT digest FROM di_snapshots ORDER BY seq DESC LIMIT 1").fetchone()
            digest = row[0] if row else None
            db.commit()
    except sqlite3.Error:
        return {"nodes": [], "edges": [], "status": "MEMORY_UNAVAILABLE", "authority": "none"}
    return {"nodes": nodes, "edges": edges, "status": "OK", "digest": digest, "revision": digest, "authority": "none"}


def dependency_correct(database, edge_id, action, payload=None, now=None):
    stamp = observation_time(now)
    if action not in ("confirm", "reject", "correct", "optional", "redundant", "ignore", "request_evidence"):
        raise ValueError("Invalid correction")
    blob = json.dumps(payload or {}, sort_keys=True)

    def writer(db):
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

    publish = globals().get("publish_recovery_lifecycle")
    build = globals().get("dependency_decision_event")
    write_with_event = globals().get("publish_recovery_write")
    if not callable(publish) or not callable(build) or not callable(write_with_event):
        try:
            from resolver.application.ports.recovery_events import publish_recovery_lifecycle as publish
            from resolver.application.ports.recovery_events import publish_recovery_write as write_with_event
            from resolver.domain.contracts.recovery_lifecycle_events import dependency_decision_event as build
        except Exception:
            publish = None
            build = None
            write_with_event = None
    published = None
    if callable(write_with_event) and callable(build):
        event_type = "dependency.rejected" if action == "reject" else "dependency.confirmed" if action == "confirm" else "dependency.changed"
        published = write_with_event(
            database,
            build(event_type=event_type, edge_id=edge_id, action=action, observed_at=stamp),
            writer,
            _dependency_sqlite,
        )
    else:
        with closing(_dependency_sqlite(database)) as db:
            db.execute("BEGIN IMMEDIATE")
            writer(db)
            db.commit()
    return {"edge_id": edge_id, "action": action, "preserved": True, "authority": "none", "lifecycle_event": published}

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


HEALTH_STATES = (
    "HEALTHY", "DEGRADED", "FAILED", "UNREACHABLE", "RECOVERING", "UNKNOWN", "STALE", "MAINTENANCE",
)


def _monitor_status(raw):
    text = str(raw or "").lower()
    if text in ("healthy", "observed_normal", "ok", "up", "active"):
        return "HEALTHY"
    if text in ("degraded", "capacity_warning", "partial"):
        return "DEGRADED"
    if text in ("failed", "health_warning", "down", "unhealthy", "critical"):
        return "FAILED"
    if text in ("unreachable", "timeout"):
        return "UNREACHABLE"
    if text in ("recovering",):
        return "RECOVERING"
    if text in ("maintenance",):
        return "MAINTENANCE"
    if text in ("stale",):
        return "STALE"
    return "UNKNOWN"


def dependency_health_collect_result(database, now=None):
    """Project approved monitoring tables. Missing rows stay absent, never healthy."""
    stamp = observation_time(now)
    samples = []
    unavailable = []
    sources = (
        ("nas_health_latest", "SELECT device,observed,result FROM nas_health_latest", "nas_health"),
        ("mikrotik_router_health_latest", "SELECT device,observed,result FROM mikrotik_router_health_latest", "mikrotik_router_health"),
        ("wan_health", "SELECT id,observed,result FROM wan_health", "wan_health"),
        ("fibaro_health_latest", "SELECT device,observed,result FROM fibaro_health_latest", "fibaro_health"),
    )
    try:
        with closing(_dependency_sqlite(database)) as db:
            present = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            for table, query, source in sources:
                if table not in present:
                    unavailable.append({"source": source, "reason": "table_absent"})
                    continue
                if table == "nas_health_latest":
                    worst = {}
                    for device, kind, resource, observed, raw in db.execute("SELECT device,kind,resource,observed,result FROM nas_health_latest"):
                        try:
                            payload = json.loads(raw) if isinstance(raw, str) else {}
                        except (TypeError, ValueError):
                            payload = {}
                        status = _monitor_status(payload.get("status"))
                        current = worst.get(device)
                        rank = {"FAILED": 4, "UNREACHABLE": 4, "DEGRADED": 3, "UNKNOWN": 2, "STALE": 2, "HEALTHY": 1}
                        if current is None or rank.get(status, 2) >= rank.get(current["status"], 2):
                            worst[device] = {
                                "asset": device, "site": payload.get("site") or "legacy", "status": status,
                                "source": source, "sample_time": payload.get("sample_time") or observed,
                                "last_success": observed if status == "HEALTHY" else None,
                                "enrollment": payload.get("resource"), "confidence": "OBSERVED",
                                "reason": None if status == "HEALTHY" else payload.get("status") or "nas_health_not_healthy",
                            }
                    samples.extend(worst.values())
                    continue
                for asset, observed, raw in db.execute(query):
                    try:
                        payload = json.loads(raw) if isinstance(raw, str) else {}
                    except (TypeError, ValueError):
                        payload = {}
                    status = _monitor_status(payload.get("status"))
                    samples.append({
                        "asset": asset, "site": payload.get("site") or "legacy", "status": status,
                        "source": source, "sample_time": payload.get("sample_time") or observed,
                        "last_success": observed if status == "HEALTHY" else None,
                        "enrollment": payload.get("device") or asset, "confidence": "OBSERVED",
                        "reason": None if status == "HEALTHY" else payload.get("status") or "monitoring_not_healthy",
                    })
    except sqlite3.Error:
        return {"samples": [], "unavailable": [{"source": "monitoring", "reason": "database_unavailable"}], "status": "MONITORING_UNAVAILABLE"}
    for sample in samples:
        sample_time = sample.get("sample_time")
        if not finite_measurement(sample_time) or stamp - float(sample_time) > 120:
            if sample["status"] == "HEALTHY":
                sample["status"] = "STALE"
                sample["reason"] = "sample_stale"
        sample["freshness"] = "FRESH" if sample["status"] not in ("STALE", "UNKNOWN") and finite_measurement(sample.get("sample_time")) and stamp - float(sample["sample_time"]) <= 120 else "STALE" if sample["status"] == "STALE" else "UNKNOWN"
        sample["observed"] = stamp
    status = "MONITORING_UNAVAILABLE" if unavailable and not samples else "OK" if samples else "EMPTY"
    return {"samples": samples, "unavailable": unavailable, "status": status}


def dependency_health_collect(database, now=None):
    """Project approved monitoring tables. Missing rows stay absent, never healthy."""
    return dependency_health_collect_result(database, now)["samples"]


def dependency_health_project(database, samples=None, now=None, graph_revision=None):
    stamp = observation_time(now)
    unavailable = []
    if samples is None:
        collected = dependency_health_collect_result(database, stamp)
        if collected.get("status") == "MONITORING_UNAVAILABLE" and not collected.get("samples"):
            snapshot = dependency_health_snapshot(database, stamp)
            snapshot["status"] = "MONITORING_UNAVAILABLE"
            snapshot["unavailable"] = collected.get("unavailable") or []
            snapshot["missing_is_not_healthy"] = True
            return snapshot
        rows = collected.get("samples") or []
        unavailable = collected.get("unavailable") or []
    else:
        rows = list(samples)

    def write_sample(db, sample, status):
        dependency_intelligence_ensure_schema(db)
        db.execute(
            """INSERT OR REPLACE INTO di_health(
                asset,site,status,source,sample_time,last_success,enrollment,confidence,freshness,reason,graph_revision,observed)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                str(sample["asset"])[:128], str(sample.get("site") or "legacy")[:64], status,
                str(sample.get("source") or "monitoring")[:64], sample.get("sample_time"), sample.get("last_success"),
                None if not sample.get("enrollment") else str(sample.get("enrollment"))[:128],
                str(sample.get("confidence") or "OBSERVED")[:32], str(sample.get("freshness") or "UNKNOWN")[:16],
                None if not sample.get("reason") else str(sample.get("reason"))[:240],
                graph_revision, stamp,
            ),
        )

    publish = globals().get("publish_recovery_lifecycle")
    build = globals().get("dependency_health_changed_event")
    write_with_event = globals().get("publish_recovery_write")
    shares = globals().get("recovery_event_bus_shares_database")
    if not callable(publish) or not callable(build) or not callable(write_with_event):
        try:
            from resolver.application.ports.recovery_events import publish_recovery_lifecycle as publish
            from resolver.application.ports.recovery_events import publish_recovery_write as write_with_event
            from resolver.application.ports.recovery_events import recovery_event_bus_shares_database as shares
            from resolver.domain.contracts.recovery_lifecycle_events import dependency_health_changed_event as build
        except Exception:
            publish = None
            build = None
            write_with_event = None
            shares = None
    published = []
    shared = bool(callable(shares) and shares(database) and callable(write_with_event) and callable(build))
    if not shared:
        with closing(_dependency_sqlite(database)) as db:
            db.execute("BEGIN IMMEDIATE")
            dependency_intelligence_ensure_schema(db)
            for sample in rows:
                if not isinstance(sample, dict) or not sample.get("asset"):
                    continue
                status = sample.get("status") if sample.get("status") in HEALTH_STATES else _monitor_status(sample.get("status"))
                write_sample(db, sample, status)
            db.commit()
    for sample in rows:
        if not isinstance(sample, dict) or not sample.get("asset"):
            continue
        status = sample.get("status") if sample.get("status") in HEALTH_STATES else _monitor_status(sample.get("status"))
        if not callable(build):
            continue
        event = build(
            asset=str(sample["asset"]),
            site=str(sample.get("site") or "legacy"),
            status=status,
            sample_time=sample.get("sample_time"),
            source=str(sample.get("source") or "monitoring"),
            graph_revision=graph_revision,
            observed_at=stamp,
        )
        if shared:
            published.append(write_with_event(
                database, event, lambda db, sample=sample, status=status: write_sample(db, sample, status), _dependency_sqlite,
            ))
        elif callable(publish):
            published.append(publish(database, event))
    snapshot = dependency_health_snapshot(database, stamp)
    snapshot["unavailable"] = unavailable
    snapshot["lifecycle_events"] = published
    return snapshot


def dependency_health_snapshot(database, now=None):
    stamp = observation_time(now)
    health = {}
    records = []
    missing_writer = False
    try:
        with closing(_dependency_sqlite(database)) as db:
            dependency_intelligence_ensure_schema(db)
            if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='di_health'").fetchone():
                missing_writer = True
            else:
                for row in db.execute("SELECT asset,site,status,source,sample_time,last_success,enrollment,confidence,freshness,reason,graph_revision,observed FROM di_health"):
                    record = dict(zip(("asset", "site", "status", "source", "sample_time", "last_success", "enrollment", "confidence", "freshness", "reason", "graph_revision", "observed"), row))
                    status = record["status"]
                    sample_time = record["sample_time"]
                    if status == "HEALTHY" and (not finite_measurement(sample_time) or stamp - float(sample_time) > 120 or float(sample_time) > stamp + 5):
                        status = "STALE"
                        record["status"] = "STALE"
                        record["reason"] = "sample_stale"
                    evaluation = "healthy" if status == "HEALTHY" else "unhealthy" if status in ("FAILED", "UNREACHABLE", "DEGRADED") else "unknown"
                    health[record["asset"]] = {"status": evaluation, "sample_time": sample_time, "state": status, "source": record["source"], "reason": record["reason"]}
                    records.append(record)
            db.commit()
    except sqlite3.Error:
        return {"health": {}, "records": [], "status": "MONITORING_UNAVAILABLE", "missing_is_not_healthy": True, "unavailable": [{"source": "monitoring", "reason": "database_unavailable"}], "authority": "none"}
    return {
        "health": health,
        "records": records,
        "status": "OK" if records else "EMPTY",
        "missing_is_not_healthy": True,
        "writer_present": not missing_writer,
        "unavailable": [],
        "authority": "none",
    }


def dependency_refresh_state(database):
    try:
        with closing(_dependency_sqlite(database)) as db:
            dependency_intelligence_ensure_schema(db)
            row = db.execute("SELECT value FROM di_refresh_meta WHERE key='last_refresh'").fetchone()
            digest = db.execute("SELECT value FROM di_refresh_meta WHERE key='evidence_digest'").fetchone()
            return {"last_refresh": None if not row else float(row[0]), "evidence_digest": None if not digest else digest[0]}
    except (sqlite3.Error, TypeError, ValueError):
        return {"last_refresh": None, "evidence_digest": None}


def dependency_refresh_mark(database, evidence_digest, now=None):
    stamp = observation_time(now)
    with closing(_dependency_sqlite(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        dependency_intelligence_ensure_schema(db)
        db.execute("INSERT OR REPLACE INTO di_refresh_meta(key,value) VALUES ('last_refresh',?)", (str(stamp),))
        db.execute("INSERT OR REPLACE INTO di_refresh_meta(key,value) VALUES ('evidence_digest',?)", (str(evidence_digest),))
        db.commit()


def dependency_learn_from_history(database, now=None):
    """Propose dependency candidates from independent verified recoveries. Never confirms them."""
    stamp = observation_time(now)
    recoveries = []
    try:
        with closing(_dependency_sqlite(database)) as db:
            dependency_intelligence_ensure_schema(db)
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='adaptive_incident_memory'").fetchone():
                recoveries = db.execute(
                    """SELECT incident,generation,site,device,service,evidence_ts,outcome_state
                       FROM adaptive_incident_memory
                       WHERE outcome_state='VERIFIED_SUCCESS' AND verification_result='independent'
                       ORDER BY evidence_ts"""
                ).fetchall()
            existing = {row[0]: row for row in db.execute("SELECT id,sample_size,operator_decision,supporting,site FROM di_candidates")}
    except sqlite3.Error:
        return {"candidates": [], "status": "MEMORY_UNAVAILABLE", "authority": "none"}
    proposals = []
    by_site = {}
    for incident, generation, site, device, service, evidence_ts, outcome in recoveries:
        by_site.setdefault(site, []).append({"incident": incident, "generation": generation, "device": device or service, "evidence_ts": evidence_ts})
    for site, rows in by_site.items():
        devices = sorted({row["device"] for row in rows if row["device"]})
        for upstream in devices:
            for downstream in devices:
                if upstream == downstream:
                    continue
                supporting = []
                seen = set()
                for row in rows:
                    if row["device"] != downstream or row["incident"] in seen:
                        continue
                    prior = [item for item in rows if item["device"] == upstream and item["evidence_ts"] <= row["evidence_ts"] and item["incident"] != row["incident"]]
                    if prior:
                        supporting.append(row["incident"])
                        seen.add(row["incident"])
                if len(supporting) < 5:
                    continue
                ident = hashlib.sha256(("%s:%s:%s" % (site, downstream, upstream)).encode()).hexdigest()
                previous = existing.get(ident)
                if previous and previous[2] in ("reject", "confirm") and int(previous[1] or 0) >= len(supporting):
                    continue
                if previous and previous[2] == "confirm":
                    continue
                proposal = {
                    "id": ident,
                    "source": downstream,
                    "target": upstream,
                    "site": site,
                    "supporting": supporting,
                    "sample_size": len(supporting),
                    "confidence": "INFERRED",
                    "operator_decision": "unreviewed",
                    "confirmed": False,
                    "proposal_sk": "Opakovane som videla, že %s sa obnovilo až po %s. Toto je kandidát, nie potvrdená závislosť." % (downstream, upstream),
                    "correlation_is_not_dependency": True,
                }
                proposals.append(proposal)
    with closing(_dependency_sqlite(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        dependency_intelligence_ensure_schema(db)
        for proposal in proposals:
            db.execute(
                """INSERT INTO di_candidates(id,source,target,supporting,contradictory,sample_size,first_seen,last_seen,confidence,operator_decision,site)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?)
                   ON CONFLICT(id) DO UPDATE SET
                     supporting=excluded.supporting,
                     sample_size=excluded.sample_size,
                     last_seen=excluded.last_seen,
                     confidence=excluded.confidence,
                     site=excluded.site,
                     operator_decision=CASE
                       WHEN di_candidates.operator_decision='reject' AND excluded.sample_size>di_candidates.sample_size THEN 'unreviewed'
                       WHEN di_candidates.operator_decision IN ('confirm','reject','correct') THEN di_candidates.operator_decision
                       ELSE 'unreviewed'
                     END""",
                (
                    proposal["id"], proposal["source"], proposal["target"], json.dumps(proposal["supporting"]), "[]",
                    proposal["sample_size"], stamp, stamp, proposal["confidence"], "unreviewed", proposal.get("site") or "legacy",
                ),
            )
        db.commit()
    return {"candidates": proposals, "confirmed": False, "authority": "none"}


def dependency_candidate_list(database):
    try:
        with closing(_dependency_sqlite(database)) as db:
            dependency_intelligence_ensure_schema(db)
            rows = db.execute("SELECT id,source,target,supporting,sample_size,confidence,operator_decision FROM di_candidates WHERE operator_decision='unreviewed' ORDER BY last_seen DESC LIMIT 20").fetchall()
    except sqlite3.Error:
        return []
    listed = []
    for ident, source, target, supporting, sample, confidence, decision in rows:
        listed.append({
            "id": ident, "source": source, "target": target, "supporting": json.loads(supporting or "[]"),
            "sample_size": sample, "confidence": confidence, "operator_decision": decision,
            "proposal_sk": "Kandidát: %s môže závisieť od %s. Podporné nezávislé obnovy: %s. Toto nie je potvrdený fakt." % (source, target, sample),
            "confirmed": False,
        })
    return listed


def _candidate_confirmation_site(db, row):
    """Return the candidate site. A missing site is recovered from supporting recoveries."""
    stored = row[4] if len(row) > 4 else None
    if stored and stored != "legacy":
        return stored
    supporting = []
    try:
        supporting = json.loads(row[2] or "[]")
    except (TypeError, ValueError):
        supporting = []
    sites = set()
    if supporting and db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='adaptive_incident_memory'").fetchone():
        for incident in supporting:
            for (site,) in db.execute("SELECT DISTINCT site FROM adaptive_incident_memory WHERE incident=?", (incident,)):
                if site:
                    sites.add(site)
    if len(sites) == 1:
        return next(iter(sites))
    if stored == "legacy" and (not sites or sites == {"legacy"}):
        return "legacy"
    return None


def dependency_candidate_decide(database, candidate_id, action, now=None):
    stamp = observation_time(now)
    if action not in ("confirm", "reject", "correct"):
        raise ValueError("Invalid candidate decision")
    with closing(_dependency_sqlite(database)) as db:
        db.execute("BEGIN IMMEDIATE")
        dependency_intelligence_ensure_schema(db)
        row = db.execute("SELECT source,target,supporting,sample_size,site,operator_decision FROM di_candidates WHERE id=?", (candidate_id,)).fetchone()
        if not row:
            db.commit()
            return {"updated": False, "reason": "candidate_absent", "authority": "none"}
        site = _candidate_confirmation_site(db, row)
        if not site:
            db.commit()
            return {"updated": False, "reason": "candidate_site_unknown", "authority": "none"}
        db.execute("UPDATE di_candidates SET operator_decision=?, last_seen=? WHERE id=?", (action, stamp, candidate_id))
        if site != (row[4] or ""):
            db.execute("UPDATE di_candidates SET site=? WHERE id=?", (site, candidate_id))
        edge_id = hashlib.sha256(("%s>%s:DEPENDS_ON:%s" % (row[0], row[1], site)).encode()).hexdigest()
        if action == "confirm":
            payload = {"id": edge_id, "source": row[0], "target": row[1], "rel_type": "DEPENDS_ON", "confidence": "CONFIRMED", "site": site, "evidence_source": "operator", "criticality": "mandatory", "direction": "forward", "discovered": stamp, "last_verified": stamp, "verification_status": "confirmed", "conditions": "{}", "manual": 1}
            payload.update(candidate_id=candidate_id, strength="HARD", operator_confirmation="confirmed")
            db.execute(
                """INSERT OR REPLACE INTO di_corrections(edge_id,action,payload,observed) VALUES (?,?,?,?)""",
                (edge_id, "confirm", json.dumps(payload), stamp),
            )
            db.execute(
                """INSERT OR REPLACE INTO di_edges(
                    id,source,target,rel_type,direction,site,evidence_source,discovered,last_verified,confidence,
                    verification_status,conditions,criticality,group_id,group_op,manual,strength,enrollment_version,
                    valid_until,operator_confirmation,group_minimum)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (edge_id, row[0], row[1], "DEPENDS_ON", "forward", site, "operator", stamp, stamp, "CONFIRMED", "confirmed", "{}", "mandatory", None, None, 1, "HARD", "", None, "confirmed", None),
            )
        elif row[5] == "confirm":
            # Never undo a separate operator edit made after candidate confirmation.
            correction = db.execute(
                "SELECT payload FROM di_corrections WHERE edge_id=? AND action='confirm'", (edge_id,)
            ).fetchone()
            saved = json.loads(correction[0]) if correction else {}
            # Older confirmations have no candidate_id. Match their full edge identity.
            if (saved.get("candidate_id", candidate_id) == candidate_id
                    and saved.get("id") == edge_id and saved.get("site") == site
                    and saved.get("source") == row[0] and saved.get("target") == row[1]
                    and saved.get("rel_type") == "DEPENDS_ON" and saved.get("evidence_source") == "operator"):
                db.execute(
                    "DELETE FROM di_edges WHERE id=? AND source=? AND target=? AND site=? AND manual=1",
                    (edge_id, row[0], row[1], site),
                )
                db.execute(
                    "UPDATE di_corrections SET action='reject', observed=? WHERE edge_id=?",
                    (stamp, edge_id),
                )
        db.rollback()

    def writer(db):
        dependency_intelligence_ensure_schema(db)
        current = db.execute("SELECT source,target,supporting,sample_size,site,operator_decision FROM di_candidates WHERE id=?", (candidate_id,)).fetchone()
        if not current:
            raise RuntimeError("candidate_absent")
        current_site = _candidate_confirmation_site(db, current)
        if not current_site:
            raise RuntimeError("candidate_site_unknown")
        db.execute("UPDATE di_candidates SET operator_decision=?, last_seen=? WHERE id=?", (action, stamp, candidate_id))
        if current_site != (current[4] or ""):
            db.execute("UPDATE di_candidates SET site=? WHERE id=?", (current_site, candidate_id))
        current_edge = hashlib.sha256(("%s>%s:DEPENDS_ON:%s" % (current[0], current[1], current_site)).encode()).hexdigest()
        if action == "confirm":
            payload = {"id": current_edge, "source": current[0], "target": current[1], "rel_type": "DEPENDS_ON", "confidence": "CONFIRMED", "site": current_site, "evidence_source": "operator", "criticality": "mandatory", "direction": "forward", "discovered": stamp, "last_verified": stamp, "verification_status": "confirmed", "conditions": "{}", "manual": 1}
            payload.update(candidate_id=candidate_id, strength="HARD", operator_confirmation="confirmed")
            db.execute(
                """INSERT OR REPLACE INTO di_corrections(edge_id,action,payload,observed) VALUES (?,?,?,?)""",
                (current_edge, "confirm", json.dumps(payload), stamp),
            )
            db.execute(
                """INSERT OR REPLACE INTO di_edges(
                    id,source,target,rel_type,direction,site,evidence_source,discovered,last_verified,confidence,
                    verification_status,conditions,criticality,group_id,group_op,manual,strength,enrollment_version,
                    valid_until,operator_confirmation,group_minimum)
                   VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (current_edge, current[0], current[1], "DEPENDS_ON", "forward", current_site, "operator", stamp, stamp, "CONFIRMED", "confirmed", "{}", "mandatory", None, None, 1, "HARD", "", None, "confirmed", None),
            )
        elif current[5] == "confirm":
            correction = db.execute(
                "SELECT payload FROM di_corrections WHERE edge_id=? AND action='confirm'", (current_edge,)
            ).fetchone()
            saved = json.loads(correction[0]) if correction else {}
            if (saved.get("candidate_id", candidate_id) == candidate_id
                    and saved.get("id") == current_edge and saved.get("site") == current_site
                    and saved.get("source") == current[0] and saved.get("target") == current[1]
                    and saved.get("rel_type") == "DEPENDS_ON" and saved.get("evidence_source") == "operator"):
                db.execute(
                    "DELETE FROM di_edges WHERE id=? AND source=? AND target=? AND site=? AND manual=1",
                    (current_edge, current[0], current[1], current_site),
                )
                db.execute(
                    "UPDATE di_corrections SET action='reject', observed=? WHERE edge_id=?",
                    (stamp, current_edge),
                )

    publish = globals().get("publish_recovery_lifecycle")
    build = globals().get("dependency_decision_event")
    write_with_event = globals().get("publish_recovery_write")
    if not callable(publish) or not callable(build) or not callable(write_with_event):
        try:
            from resolver.application.ports.recovery_events import publish_recovery_lifecycle as publish
            from resolver.application.ports.recovery_events import publish_recovery_write as write_with_event
            from resolver.domain.contracts.recovery_lifecycle_events import dependency_decision_event as build
        except Exception:
            publish = None
            build = None
            write_with_event = None
    published = None
    if callable(write_with_event) and callable(build):
        event_type = "dependency.rejected" if action == "reject" else "dependency.confirmed" if action == "confirm" else "dependency.changed"
        published = write_with_event(
            database,
            build(
                event_type=event_type,
                edge_id=str(candidate_id),
                action=action,
                site=site,
                source_asset=row[0],
                target_asset=row[1],
                observed_at=stamp,
            ),
            writer,
            _dependency_sqlite,
        )
    else:
        with closing(_dependency_sqlite(database)) as db:
            db.execute("BEGIN IMMEDIATE")
            writer(db)
            db.commit()
    return {"updated": True, "action": action, "graph_confirmed": action == "confirm", "authority": "none", "lifecycle_event": published}


def dependency_evidence_digest(database):
    parts = []
    try:
        with closing(_dependency_sqlite(database)) as db:
            present = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            for table, column in (
                ("nas_health_latest", "observed"),
                ("mikrotik_router_health_latest", "observed"),
                ("wan_health", "observed"),
                ("topology_inventory", "device"),
                ("dependency_memory", "source"),
                ("monitoring_targets", "target"),
                ("di_corrections", "observed"),
            ):
                if table not in present:
                    continue
                row = db.execute("SELECT COUNT(*), MAX(%s) FROM %s" % (column, table)).fetchone()
                parts.append("%s:%s:%s" % (table, row[0], row[1]))
    except sqlite3.Error:
        return "unavailable"
    return hashlib.sha256("|".join(parts).encode()).hexdigest()


from resolver.application.ports.dependency_graph import bind_dependency_graph

bind_dependency_graph(
    dependency_graph_persist=dependency_graph_persist,
    dependency_graph_load=dependency_graph_load,
    dependency_intelligence_ensure_schema=dependency_intelligence_ensure_schema,
    open_dependency_database=_dependency_sqlite,
    dependency_health_snapshot=dependency_health_snapshot,
    dependency_health_project=dependency_health_project,
    dependency_refresh_state=dependency_refresh_state,
    dependency_refresh_mark=dependency_refresh_mark,
    dependency_evidence_digest=dependency_evidence_digest,
    dependency_learn_from_history=dependency_learn_from_history,
    dependency_candidate_list=dependency_candidate_list,
    dependency_history_compare=dependency_history_compare,
)
