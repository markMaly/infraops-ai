"""F94: natural-language investigation mapped to bounded diagnostic workflows over real evidence."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json
import json
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

WORKFLOWS = {
    "zyxel_wifi_slow": {"keywords": ("zyxel", "wifi", "wi-fi", "wireless", "slow"), "diagnostic": "zyxel_wifi", "requires_evidence": True},
    "dns_port": {"keywords": ("dns1", "dns2", "port", "mikrotik"), "diagnostic": "port_intelligence", "requires_evidence": True},
    "wan_failover": {"keywords": ("starlink", "teltonika", "failover", "multi-wan", "multiwan"), "diagnostic": "multiwan_intelligence", "requires_evidence": True},
    "plex_transcode": {"keywords": ("plex", "transcod"), "diagnostic": "plex_media", "requires_evidence": True},
    "qnap_health": {"keywords": ("qnap", "storage", "healthy"), "diagnostic": "qnap_storage", "requires_evidence": True},
    "netatmo_unavailable": {"keywords": ("netatmo", "unavailable", "heating"), "diagnostic": "netatmo_heating", "requires_evidence": True},
    "malachov_reachability": {"keywords": ("malachov", "reachable"), "diagnostic": "cross_site_connectivity", "requires_evidence": True},
    "maintenance_needed": {"keywords": ("maintenance", "needs"), "diagnostic": "maintenance_calendar", "requires_evidence": True},
}


def nl_investigation_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 32:
        raise ValueError("Invalid NL investigation enrollment")
    result, seen = [], set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"workflow_id", "enabled"}:
            raise ValueError("Invalid NL workflow")
        wid, enabled = entry["workflow_id"], entry["enabled"]
        if wid not in WORKFLOWS or wid in seen:
            raise ValueError("Unsupported or duplicate workflow")
        if enabled is not True and enabled is not False:
            raise ValueError("Invalid enabled flag")
        seen.add(wid)
        result.append({"workflow_id": wid, "enabled": enabled})
    return result


def translate_question(question, enrollment, evidence_packs):
    """Map a question to a bounded workflow; invent nothing when evidence is missing."""
    if not isinstance(question, str) or not 1 <= len(question) <= 512:
        raise ValueError("Invalid question")
    specs = {e["workflow_id"]: e for e in nl_investigation_enrollment(enrollment)}
    if not isinstance(evidence_packs, dict):
        raise ValueError("Invalid evidence packs")
    lowered = question.lower()
    matched = None
    for wid, meta in WORKFLOWS.items():
        if wid not in specs or not specs[wid]["enabled"]:
            continue
        if all(any(token in lowered for token in (kw,)) for kw in meta["keywords"][:1]) or any(
            kw in lowered for kw in meta["keywords"]
        ):
            # Prefer workflows with the most keyword hits.
            hits = sum(1 for kw in meta["keywords"] if kw in lowered)
            if matched is None or hits > matched[0]:
                matched = (hits, wid, meta)
    if matched is None:
        return {
            "matched": False,
            "workflow_id": None,
            "diagnostic": None,
            "answer": None,
            "invented_data": False,
            "authority": "none",
            "reason": "no_enrolled_workflow",
        }
    _, wid, meta = matched
    pack = evidence_packs.get(meta["diagnostic"])
    freshness = None
    confidence = "none"
    source = meta["diagnostic"]
    if not isinstance(pack, dict) or not pack:
        return {
            "matched": True,
            "workflow_id": wid,
            "diagnostic": meta["diagnostic"],
            "answer": None,
            "source": source,
            "freshness": None,
            "confidence": "none",
            "invented_data": False,
            "authority": "none",
            "reason": "missing_evidence",
        }
    freshness = pack.get("observed") if type(pack.get("observed")) in (int, float) else pack.get("freshness")
    confidence = pack.get("confidence") if isinstance(pack.get("confidence"), str) else "observed"
    summary = pack.get("summary") if isinstance(pack.get("summary"), str) else None
    if summary is None:
        status = pack.get("status")
        summary = f"{meta['diagnostic']} status={status}" if status is not None else f"{meta['diagnostic']} evidence present"
    return {
        "matched": True,
        "workflow_id": wid,
        "diagnostic": meta["diagnostic"],
        "answer": summary,
        "source": source,
        "freshness": freshness,
        "confidence": confidence,
        "invented_data": False,
        "authority": "none",
        "evidence": {k: pack[k] for k in list(pack)[:12]},
    }


def nl_investigation_collect(database, enrollment, question, evidence_packs, now=None):
    if evidence_packs is None:
        return {"status": "unavailable", "reason": "live_collector_not_configured", "authority": "none", "fabricated": False}
    now = time.time() if now is None else now
    result = translate_question(question, enrollment, evidence_packs)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS nl_investigation_latest (scope TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        db.execute(
            "INSERT OR REPLACE INTO nl_investigation_latest VALUES (?,?,?)",
            ("latest", now, json.dumps({**result, "question_len": len(question)})),
        )


def nl_investigation_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='nl_investigation_latest'").fetchone():
            return {"latest": None, "authority": "none", "invented_data": False}
        row = db.execute("SELECT observed,result FROM nl_investigation_latest WHERE scope=? LIMIT 1", ("latest",)).fetchone()
    if not row:
        return {"latest": None, "authority": "none", "invented_data": False}
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 3600:
        value["status"] = "stale"
    value["authority"] = "none"
    value["invented_data"] = False
    return {"latest": value, "observed": stamp, "authority": "none", "invented_data": False}


def nl_investigation_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_NL_INVESTIGATION_ENABLED") == "1":
                question = os.environ.get("INFRAOPS_NL_INVESTIGATION_QUESTION", "")
                if question:
                    nl_investigation_collect(
                        DB,
                        json.loads(os.environ.get("INFRAOPS_NL_INVESTIGATION_ENROLLMENT", "[]")),
                        question,
                        live_payload_or_skip("INFRAOPS_NL_INVESTIGATION_TEST_INJECT", "INFRAOPS_NL_INVESTIGATION_EVIDENCE", "{}"),
                    )
        except Exception as exc:
            log_worker_failure('nl_investigation', exc)
        time.sleep(60)
