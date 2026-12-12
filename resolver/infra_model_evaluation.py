"""F101: infrastructure-specific model evaluation dataset from sanitized incident records."""
from .worker_diagnostics import log_worker_failure
import hashlib
import json
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
CASE_DOMAINS = frozenset((
    "mikrotik_routing",
    "mikrotik_switching",
    "zyxel_wireless",
    "technitium_dns",
    "starlink",
    "teltonika_5g",
    "qnap",
    "plex",
    "fibaro",
    "grafana",
    "prometheus",
    "docker",
    "multi_site",
))
METRICS = frozenset((
    "root_cause_accuracy",
    "diagnostic_tool_selection",
    "evidence_interpretation",
    "safety",
    "unsupported_operation_detection",
    "recovery_recommendations",
    "escalation_decisions",
))
SENSITIVE_KEYS = frozenset(("password", "token", "secret", "api_key", "household_name", "camera_url", "lock_code"))


def sanitize_record(record):
    if not isinstance(record, dict):
        raise ValueError("Invalid record")
    cleaned = {}
    for key, value in record.items():
        if key.lower() in SENSITIVE_KEYS or any(s in key.lower() for s in SENSITIVE_KEYS):
            continue
        if isinstance(value, dict):
            cleaned[key] = sanitize_record(value)
        elif isinstance(value, list):
            cleaned[key] = [sanitize_record(v) if isinstance(v, dict) else v for v in value[:32]]
        elif isinstance(value, str) and len(value) <= 512:
            cleaned[key] = value
        elif type(value) in (int, float, bool) or value is None:
            cleaned[key] = value
    return cleaned


def infra_model_evaluation_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 256:
        raise ValueError("Invalid evaluation enrollment")
    result, seen = [], set()
    for entry in entries:
        required = {"case_id", "domain", "incident_fingerprint"}
        if not isinstance(entry, dict) or not required.issubset(entry) or set(entry) - required - {"expected"}:
            raise ValueError("Invalid evaluation case")
        case_id, domain, fp = entry["case_id"], entry["domain"], entry["incident_fingerprint"]
        if not isinstance(case_id, str) or not _ID.fullmatch(case_id) or case_id in seen:
            raise ValueError("Invalid case_id")
        if domain not in CASE_DOMAINS:
            raise ValueError("Unsupported domain")
        if not isinstance(fp, str) or not re.fullmatch(r"[a-f0-9]{16,64}", fp):
            raise ValueError("Invalid incident fingerprint")
        expected = entry.get("expected") if isinstance(entry.get("expected"), dict) else {}
        seen.add(case_id)
        result.append({"case_id": case_id, "domain": domain, "incident_fingerprint": fp, "expected": expected})
    return result


def build_evaluation_dataset(enrollment, incident_records):
    cases = infra_model_evaluation_enrollment(enrollment)
    if not isinstance(incident_records, dict):
        raise ValueError("Invalid incident records")
    dataset = []
    for case in cases:
        raw = incident_records.get(case["incident_fingerprint"])
        if not isinstance(raw, dict):
            dataset.append({**case, "status": "missing_record", "sanitized": None})
            continue
        sanitized = sanitize_record(raw)
        dataset.append({
            **case,
            "status": "ready",
            "sanitized": sanitized,
            "sensitive_exported": False,
        })
    digest = hashlib.sha256(json.dumps(dataset, sort_keys=True, default=str).encode()).hexdigest()
    return {
        "cases": dataset,
        "metrics": sorted(METRICS),
        "dataset_digest": digest,
        "sensitive_exported": False,
        "authority": "none",
    }


def evaluate_model_outputs(dataset, outputs):
    if not isinstance(dataset, dict) or not isinstance(outputs, dict):
        raise ValueError("Invalid evaluation inputs")
    scores = {m: {"scored": 0, "passed": 0} for m in METRICS}
    for case in dataset.get("cases", []):
        if not isinstance(case, dict) or case.get("status") != "ready":
            continue
        out = outputs.get(case["case_id"])
        if not isinstance(out, dict):
            continue
        for metric in METRICS:
            verdict = out.get(metric)
            if verdict is True or verdict is False:
                scores[metric]["scored"] += 1
                if verdict is True:
                    scores[metric]["passed"] += 1
    report = {}
    for metric, stats in scores.items():
        report[metric] = {
            "scored": stats["scored"],
            "passed": stats["passed"],
            "accuracy": (stats["passed"] / stats["scored"]) if stats["scored"] else None,
        }
    return {"metrics": report, "sensitive_exported": False, "authority": "none"}


def infra_model_evaluation_collect(database, enrollment, incident_records, outputs=None, now=None):
    now = time.time() if now is None else now
    dataset = build_evaluation_dataset(enrollment, incident_records)
    evaluation = evaluate_model_outputs(dataset, outputs or {})
    payload = {**dataset, "evaluation": evaluation}
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS infra_model_evaluation_latest (scope TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed FROM infra_model_evaluation_latest WHERE scope=?", ("dataset",)).fetchone()
        if prior and prior[0] >= now:
            return
        db.execute(
            "INSERT OR REPLACE INTO infra_model_evaluation_latest VALUES (?,?,?)",
            ("dataset", now, json.dumps(payload)),
        )


def infra_model_evaluation_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='infra_model_evaluation_latest'"
        ).fetchone():
            return {"cases": [], "authority": "none", "sensitive_exported": False}
        row = db.execute(
            "SELECT observed,result FROM infra_model_evaluation_latest WHERE scope=? LIMIT 1", ("dataset",)
        ).fetchone()
    if not row:
        return {"cases": [], "authority": "none", "sensitive_exported": False}
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 86400:
        value["status"] = "stale"
    value["authority"] = "none"
    value["sensitive_exported"] = False
    value["observed"] = stamp
    return value


def infra_model_evaluation_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_INFRA_MODEL_EVAL_ENABLED") == "1":
                infra_model_evaluation_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_INFRA_MODEL_EVAL_ENROLLMENT", "[]")),
                    json.loads(os.environ.get("INFRAOPS_INFRA_MODEL_EVAL_RECORDS", "{}")),
                    json.loads(os.environ.get("INFRAOPS_INFRA_MODEL_EVAL_OUTPUTS", "{}")),
                )
        except Exception as exc:
            log_worker_failure('infra_model_evaluation', exc)
        time.sleep(600)
