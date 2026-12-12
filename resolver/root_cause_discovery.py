"""F143: investigate underlying cause — extends root_cause; avoid multi-downstream restarts."""
from .worker_diagnostics import log_worker_failure
import json
import re
import sqlite3
import time
from contextlib import closing

from .root_cause import root_cause_candidates
from .worker_inputs import live_payload_or_skip, env_json

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def root_cause_discovery_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 64:
        raise ValueError("Invalid root-cause discovery enrollment")
    result, seen = [], set()
    for entry in entries:
        required = {"incident_id", "device", "symptom"}
        if not isinstance(entry, dict) or not required.issubset(entry) or set(entry) - required - {"site_id"}:
            raise ValueError("Invalid discovery case")
        iid, device, symptom = entry["incident_id"], entry["device"], entry["symptom"]
        if any(not isinstance(v, str) or not _ID.fullmatch(v) for v in (iid, device, symptom)):
            raise ValueError("Invalid discovery identity")
        if iid in seen:
            raise ValueError("Duplicate incident_id")
        site_id = entry.get("site_id")
        if site_id is not None and site_id not in ("bernolakovo", "malachov", "shared"):
            raise ValueError("Invalid site_id")
        seen.add(iid)
        result.append({"incident_id": iid, "device": device, "symptom": symptom, "site_id": site_id})
    return result


def discover_root_causes(enrollment, cases, dependencies, evidence_packs, now=None):
    """Distinguish root cause from downstream symptoms; gather more evidence when conflicting."""
    now = time.time() if now is None else now
    specs = root_cause_discovery_enrollment(enrollment)
    if not isinstance(evidence_packs, dict):
        raise ValueError("Invalid evidence packs")
    # Reuse enrolled dependency hypotheses from existing root_cause engine.
    candidates = root_cause_candidates(cases, dependencies, now)
    discoveries = []
    for spec in specs:
        upstream = candidates.get(spec["incident_id"], [])
        packs = evidence_packs.get(spec["incident_id"]) if isinstance(evidence_packs.get(spec["incident_id"]), dict) else {}
        topology = packs.get("topology") if isinstance(packs.get("topology"), dict) else {}
        logs = packs.get("logs") if isinstance(packs.get("logs"), list) else []
        metrics = packs.get("metrics") if isinstance(packs.get("metrics"), dict) else {}
        config_changes = packs.get("config_changes") if isinstance(packs.get("config_changes"), list) else []
        history = packs.get("history") if isinstance(packs.get("history"), list) else []
        jira = packs.get("jira") if isinstance(packs.get("jira"), list) else []
        hypotheses = list(upstream)
        if topology.get("upstream_failed") and topology.get("upstream_device"):
            hypotheses.append({
                "device": topology["upstream_device"],
                "reason": "topology_upstream_failed",
                "confidence": "candidate",
            })
        if config_changes:
            # BUG-231: historical correlation alone is not causal proof.
            hypotheses.append({"device": spec["device"], "reason": "recent_config_change", "confidence": "hypothesis"})
        # Conflict: multiple distinct upstream devices claimed.
        devices = {h.get("device") for h in hypotheses if isinstance(h, dict) and h.get("device")}
        conflict = len(devices) > 1
        supporting = (
            topology.get("upstream_failed") is True
            or metrics.get("local_failure") is True
            or bool(logs)
            or any(isinstance(h, dict) and h.get("confidence") in ("candidate", "probable", "confirmed") for h in hypotheses)
        )
        # Only promote confirmed/probable with independent supporting evidence.
        confirmed = [
            h for h in hypotheses
            if isinstance(h, dict) and h.get("confidence") in ("confirmed", "probable") and h.get("device")
        ]
        root = None
        confidence = "hypothesis"
        if conflict:
            confidence = "investigation_required"
        elif len(confirmed) == 1 and supporting:
            root = confirmed[0]["device"]
            confidence = confirmed[0].get("confidence", "probable")
        elif len(devices) == 1 and supporting and not (len(hypotheses) == 1 and hypotheses[0].get("reason") == "recent_config_change"):
            root = next(iter(devices))
            confidence = "probable"
        elif not devices and metrics.get("local_failure") is True:
            root = spec["device"]
            confidence = "probable"
        need_more = conflict or root is None or confidence == "hypothesis" or not supporting
        discoveries.append({
            "incident_id": spec["incident_id"],
            "device": spec["device"],
            "symptom": spec["symptom"],
            "site_id": spec["site_id"],
            "root_cause_device": root if confidence in ("probable", "confirmed") and not conflict else None,
            "cause_confidence": confidence,
            "hypotheses": hypotheses[:8],
            "conflict": conflict,
            "need_more_evidence": need_more,
            "evidence_sources": {
                "topology": bool(topology),
                "logs": bool(logs),
                "metrics": bool(metrics),
                "config_changes": bool(config_changes),
                "history": bool(history),
                "jira": bool(jira),
            },
            # Do not restart multiple downstream services for one upstream failure.
            "restart_all_downstream": False,
            "authority": "none",
        })
    return {
        "discoveries": discoveries,
        "restart_all_downstream": False,
        "authority": "none",
    }


def root_cause_discovery_collect(database, enrollment, cases, dependencies, evidence_packs, now=None):
    if evidence_packs is None:
        return {"status": "unavailable", "reason": "live_collector_not_configured", "authority": "none", "fabricated": False}
    now = time.time() if now is None else now
    result = discover_root_causes(enrollment, cases, dependencies, evidence_packs, now)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS root_cause_discovery_latest (scope TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed,result FROM root_cause_discovery_latest WHERE scope=?", ("global",)).fetchone()
        if prior and prior[0] >= now:
            try:
                return json.loads(prior[1])
            except (TypeError, ValueError, json.JSONDecodeError):
                return {"discoveries": [], "authority": "none", "restart_all_downstream": False, "status": "unavailable"}
        db.execute(
            "INSERT OR REPLACE INTO root_cause_discovery_latest VALUES (?,?,?)",
            ("global", now, json.dumps(result)),
        )
    return result


def root_cause_discovery_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='root_cause_discovery_latest'").fetchone():
            return {"discoveries": [], "authority": "none", "restart_all_downstream": False}
        row = db.execute("SELECT observed,result FROM root_cause_discovery_latest WHERE scope=? LIMIT 1", ("global",)).fetchone()
    if not row:
        return {"discoveries": [], "authority": "none", "restart_all_downstream": False}
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 3600:
        value["status"] = "stale"
    value["authority"] = "none"
    value["restart_all_downstream"] = False
    value["observed"] = stamp
    return value


def root_cause_discovery_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_ROOT_CAUSE_DISCOVERY_ENABLED") == "1":
                root_cause_discovery_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_ROOT_CAUSE_DISCOVERY_ENROLLMENT", "[]")),
                    live_payload_or_skip("INFRAOPS_ROOT_CAUSE_DISCOVERY_TEST_INJECT", "INFRAOPS_ROOT_CAUSE_DISCOVERY_CASES", "[]"),
                    json.loads(os.environ.get("INFRAOPS_ROOT_CAUSE_DISCOVERY_DEPS", "{}")),
                    live_payload_or_skip("INFRAOPS_ROOT_CAUSE_DISCOVERY_TEST_INJECT", "INFRAOPS_ROOT_CAUSE_DISCOVERY_EVIDENCE", "{}"),
                )
        except Exception as exc:
            log_worker_failure('root_cause_discovery', exc)
        time.sleep(60)
