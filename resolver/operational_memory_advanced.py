"""F117–F122: temporal knowledge, success/failure memory, consolidation, freshness, decisions.

Previous success never authorizes physical execution. Do not invent historical reasons.
"""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, substantive_payload
import json
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")

FAILURE_KINDS = frozenset((
    "incorrect_diagnosis",
    "incorrect_target",
    "unsupported_operation",
    "invalid_prerequisites",
    "temporary_connectivity_failure",
    "device_state_change",
    "policy_rejection",
    "failed_verification",
    "ambiguous_execution",
))


def temporal_query(observations, question_kind, at_time=None):
    """F117: time-versioned infrastructure knowledge queries."""
    if not isinstance(observations, list) or len(observations) > 1000:
        raise ValueError("Invalid observations")
    if question_kind not in (
        "port_connection",
        "ip_change",
        "wan_failover_config",
        "firmware_before_incident",
        "services_affected_by_topology",
    ):
        raise ValueError("Unsupported question kind")
    at_time = time.time() if at_time is None else at_time
    if type(at_time) not in (int, float):
        raise ValueError("Invalid at_time")
    historical = []
    current = []
    for obs in observations:
        if not isinstance(obs, dict):
            continue
        stamp = obs.get("observed")
        if type(stamp) not in (int, float):
            continue
        row = {
            "device": obs.get("device"),
            "attribute": obs.get("attribute"),
            "value": obs.get("value"),
            "observed": stamp,
            "immutable": True,
        }
        if stamp <= at_time:
            historical.append(row)
        current.append(row)
    historical.sort(key=lambda r: r["observed"], reverse=True)
    return {
        "question_kind": question_kind,
        "at_time": at_time,
        "historical": historical[:50],
        "current_distinct": current != historical,
        "authority": "none",
        "automatic_write": False,
    }


def record_successful_strategy(record):
    """F118: structured successful verified strategy — never authorizes future writes."""
    if not isinstance(record, dict):
        raise ValueError("Invalid strategy record")
    required = (
        "strategy_id",
        "context",
        "device_identities",
        "symptoms",
        "preconditions",
        "operations",
        "verification_evidence",
        "duration_seconds",
    )
    if any(k not in record for k in required):
        raise ValueError("Incomplete strategy record")
    sid = record["strategy_id"]
    if not isinstance(sid, str) or not _ID.fullmatch(sid):
        raise ValueError("Invalid strategy_id")
    if not isinstance(record["device_identities"], list) or any(not isinstance(d, str) or not _ID.fullmatch(d) for d in record["device_identities"]):
        raise ValueError("Invalid device identities")
    if type(record["duration_seconds"]) not in (int, float) or record["duration_seconds"] < 0:
        raise ValueError("Invalid duration")
    return {
        "strategy_id": sid,
        "context": record["context"],
        "device_identities": list(record["device_identities"]),
        "symptoms": list(record["symptoms"]) if isinstance(record["symptoms"], list) else [],
        "preconditions": list(record["preconditions"]) if isinstance(record["preconditions"], list) else [],
        "operations": list(record["operations"]) if isinstance(record["operations"], list) else [],
        "verification_evidence": record["verification_evidence"],
        "duration_seconds": record["duration_seconds"],
        "side_effects": record.get("side_effects") if isinstance(record.get("side_effects"), list) else [],
        "jira_tickets": record.get("jira_tickets") if isinstance(record.get("jira_tickets"), list) else [],
        "recurrence": record.get("recurrence"),
        "revalidate_prerequisites": True,
        "authorizes_physical_execution": False,
        "authority": "none",
        "automatic_write": False,
    }


def record_failed_strategy(record):
    """F119: contextual failure memory — prevent repeating ineffective strategies."""
    if not isinstance(record, dict) or "strategy_id" not in record or "failure_kind" not in record:
        raise ValueError("Invalid failure record")
    sid, kind = record["strategy_id"], record["failure_kind"]
    if not isinstance(sid, str) or not _ID.fullmatch(sid):
        raise ValueError("Invalid strategy_id")
    if kind not in FAILURE_KINDS:
        raise ValueError("Invalid failure_kind")
    return {
        "strategy_id": sid,
        "failure_kind": kind,
        "context": record.get("context"),
        "conditions": record.get("conditions") if isinstance(record.get("conditions"), dict) else {},
        "prevent_repeat_under_equivalent_conditions": True,
        "reevaluate_when_context_changes": True,
        "authority": "none",
        "automatic_write": False,
    }


def consolidate_knowledge(findings):
    """F120: consolidate duplicates — preserve originals; review before runbook promotion."""
    if not isinstance(findings, list) or not findings or len(findings) > 256:
        raise ValueError("Invalid findings")
    by_key = {}
    for finding in findings:
        if not isinstance(finding, dict) or "key" not in finding or "evidence_ref" not in finding:
            raise ValueError("Invalid finding")
        key = finding["key"]
        if not isinstance(key, str) or not 1 <= len(key) <= 128:
            raise ValueError("Invalid finding key")
        bucket = by_key.setdefault(key, {"key": key, "evidence_refs": [], "conflicts": [], "confidence": [], "conditions": [], "feedback": []})
        bucket["evidence_refs"].append(finding["evidence_ref"])
        if finding.get("conflict"):
            bucket["conflicts"].append(finding["conflict"])
        if finding.get("confidence") is not None:
            bucket["confidence"].append(finding["confidence"])
        if finding.get("applicability"):
            bucket["conditions"].append(finding["applicability"])
        if finding.get("operator_feedback"):
            bucket["feedback"].append(finding["operator_feedback"])
    entries = []
    for key, bucket in sorted(by_key.items()):
        entries.append({
            **bucket,
            "synthesized": True,
            "overwrites_historical_evidence": False,
            "promotable_to_runbook": False,
            "requires_review": True,
            "last_validation": None,
            "authority": "none",
        })
    return {"entries": entries, "authority": "none", "automatic_write": False}


def invalidate_stale_knowledge(entries, infrastructure_changes, now=None):
    """F121: controlled forgetting — preserve history, exclude outdated assumptions."""
    now = time.time() if now is None else now
    if not isinstance(entries, list) or not isinstance(infrastructure_changes, list):
        raise ValueError("Invalid freshness inputs")
    change_kinds = set()
    for change in infrastructure_changes:
        if not isinstance(change, dict) or "kind" not in change:
            raise ValueError("Invalid infrastructure change")
        kind = change["kind"]
        if kind not in (
            "device_moved_port",
            "mikrotik_replaced",
            "zyxel_firmware_updated",
            "dns_config_changed",
            "wan_provider_replaced",
            "addressing_changed",
            "operator_correction",
        ):
            raise ValueError("Unsupported change kind")
        change_kinds.add(kind)
    rows = []
    for entry in entries:
        if not isinstance(entry, dict) or "knowledge_id" not in entry:
            raise ValueError("Invalid knowledge entry")
        depends = entry.get("depends_on_kinds") if isinstance(entry.get("depends_on_kinds"), list) else []
        stale = bool(set(depends) & change_kinds) or entry.get("operator_invalidated") is True
        rows.append({
            "knowledge_id": entry["knowledge_id"],
            "historical_preserved": True,
            "excluded_from_current_decisions": stale,
            "invalidated_by": sorted(set(depends) & change_kinds),
            "authority": "none",
        })
    return {"entries": rows, "observed": now, "authority": "none", "automatic_write": False}


def record_decision(decision, invent_reason=False):
    """F122: architectural/operational decision memory — never invent unrecorded reasons."""
    if invent_reason is True:
        raise ValueError("Invented historical reasons are not allowed")
    if not isinstance(decision, dict):
        raise ValueError("Invalid decision")
    required = ("decision_id", "topic", "choice", "recorded_reason")
    if any(k not in decision for k in required):
        raise ValueError("Incomplete decision")
    did = decision["decision_id"]
    if not isinstance(did, str) or not _ID.fullmatch(did):
        raise ValueError("Invalid decision_id")
    reason = decision["recorded_reason"]
    if not isinstance(reason, str) or not 1 <= len(reason) <= 1000:
        raise ValueError("Invalid recorded_reason")
    if reason.strip() == "" or reason.lower() in ("unknown", "n/a", "invented"):
        raise ValueError("Recorded reason required")
    return {
        "decision_id": did,
        "topic": decision["topic"],
        "choice": decision["choice"],
        "recorded_reason": reason,
        "alternatives": decision.get("alternatives") if isinstance(decision.get("alternatives"), list) else [],
        "constraints": decision.get("constraints") if isinstance(decision.get("constraints"), list) else [],
        "evidence": decision.get("evidence") if isinstance(decision.get("evidence"), list) else [],
        "invented": False,
        "authority": "none",
        "automatic_write": False,
    }


def operational_memory_advanced_collect(database, payload, now=None):
    now = time.time() if now is None else now
    if not isinstance(payload, dict):
        raise ValueError("Invalid memory payload")
    result = {
        "temporal": payload.get("temporal"),
        "success": payload.get("success"),
        "failure": payload.get("failure"),
        "consolidated": payload.get("consolidated"),
        "freshness": payload.get("freshness"),
        "decisions": payload.get("decisions"),
        "authorizes_physical_execution": False,
        "authority": "none",
        "automatic_write": False,
    }
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS operational_memory_advanced_latest (scope TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed,result FROM operational_memory_advanced_latest WHERE scope=?", ("global",)).fetchone()
        if prior and prior[0] >= now:
            try:
                return json.loads(prior[1])
            except (TypeError, ValueError, json.JSONDecodeError):
                return {"authority": "none", "authorizes_physical_execution": False, "automatic_write": False, "status": "unavailable"}
        db.execute("INSERT OR REPLACE INTO operational_memory_advanced_latest VALUES (?,?,?)", ("global", now, json.dumps(result)))
    return result


def operational_memory_advanced_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='operational_memory_advanced_latest'").fetchone():
            return {"authority": "none", "authorizes_physical_execution": False, "automatic_write": False}
        row = db.execute("SELECT observed,result FROM operational_memory_advanced_latest WHERE scope=? LIMIT 1", ("global",)).fetchone()
    if not row:
        return {"authority": "none", "authorizes_physical_execution": False, "automatic_write": False}
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 1800:
        value["status"] = "stale"
    value["authority"] = "none"
    value["authorizes_physical_execution"] = False
    value["automatic_write"] = False
    value["observed"] = stamp
    return value


def operational_memory_advanced_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_OPERATIONAL_MEMORY_ADVANCED_ENABLED") == "1":
                payload = live_payload_or_skip(
                    "INFRAOPS_OPERATIONAL_MEMORY_ADVANCED_TEST_INJECT",
                    "INFRAOPS_OPERATIONAL_MEMORY_ADVANCED_PAYLOAD",
                    "{}",
                )
                if substantive_payload(payload):
                    operational_memory_advanced_collect(DB, payload)
        except Exception as exc:
            log_worker_failure('operational_memory_advanced', exc)
        time.sleep(120)
