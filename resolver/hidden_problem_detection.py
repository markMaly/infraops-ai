"""F142: discover problems without existing Grafana alert rules — never fabricate observations."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json
import json
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PROBLEM_KINDS = frozenset((
    "link_speed_degraded",
    "wifi_excessive_retransmissions",
    "dns_config_inconsistency",
    "container_app_unavailable",
    "storage_approaching_exhaustion",
    "plex_transcode_degraded",
    "tunnel_up_app_unreachable",
    "missing_monitoring_coverage",
))


def hidden_problem_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 64:
        raise ValueError("Invalid hidden problem enrollment")
    result, seen = [], set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"detector_id", "kind", "target"}:
            raise ValueError("Invalid detector")
        did, kind, target = entry["detector_id"], entry["kind"], entry["target"]
        if not isinstance(did, str) or not _ID.fullmatch(did) or did in seen:
            raise ValueError("Invalid detector_id")
        if kind not in PROBLEM_KINDS:
            raise ValueError("Unsupported problem kind")
        if not isinstance(target, str) or not _ID.fullmatch(target):
            raise ValueError("Invalid target")
        seen.add(did)
        result.append({"detector_id": did, "kind": kind, "target": target})
    return result


def detect_hidden_problems(enrollment, observations, existing_alert_rules=None):
    specs = hidden_problem_enrollment(enrollment)
    if not isinstance(observations, dict):
        raise ValueError("Invalid observations")
    rules = set(existing_alert_rules or [])
    if any(not isinstance(r, str) or not _ID.fullmatch(r) for r in rules):
        raise ValueError("Invalid alert rules")
    problems, coverage_gaps = [], []
    import math
    now = None
    for spec in specs:
        obs = observations.get(spec["detector_id"])
        if not isinstance(obs, dict) or obs.get("evidence") is not True:
            continue  # never fabricate
        # BUG-239: require finite fresh observation timestamp.
        stamp = obs.get("observed")
        if type(stamp) not in (int, float) or not math.isfinite(stamp):
            continue
        matched = False
        kind = spec["kind"]
        if kind == "link_speed_degraded" and obs.get("negotiated_mbps") is not None and obs.get("expected_mbps") is not None:
            matched = type(obs["negotiated_mbps"]) in (int, float) and type(obs["expected_mbps"]) in (int, float) and obs["negotiated_mbps"] < obs["expected_mbps"]
        elif kind == "wifi_excessive_retransmissions" and type(obs.get("retry_rate")) in (int, float):
            matched = obs["retry_rate"] >= float(obs.get("threshold", 0.2))
        elif kind == "dns_config_inconsistency":
            # BUG-216: missing DNS2 is unknown, not drift — both sides required and fresh.
            dns1, dns2 = obs.get("dns1"), obs.get("dns2")
            matched = (
                dns1 is not None
                and dns2 is not None
                and dns1 != dns2
                and obs.get("dns1_fresh") is True
                and obs.get("dns2_fresh") is True
            )
        elif kind == "container_app_unavailable":
            matched = obs.get("container_running") is True and obs.get("application_ok") is False
        elif kind == "storage_approaching_exhaustion" and type(obs.get("used_percent")) in (int, float):
            matched = obs["used_percent"] >= float(obs.get("threshold", 90))
        elif kind == "plex_transcode_degraded":
            matched = obs.get("unexpected_transcode") is True
        elif kind == "tunnel_up_app_unreachable":
            matched = obs.get("tunnel_connected") is True and obs.get("app_reachable") is False
        elif kind == "missing_monitoring_coverage":
            matched = obs.get("coverage_missing") is True
        if not matched:
            continue
        alert_name = kind
        if alert_name not in rules:
            coverage_gaps.append({
                "kind": kind,
                "target": spec["target"],
                "proposal": f"alert_rule:{kind}",
                "proposal_only": True,
            })
        problems.append({
            "detector_id": spec["detector_id"],
            "kind": kind,
            "target": spec["target"],
            "evidence_backed": True,
            "has_grafana_rule": alert_name in rules,
            "fabricated": False,
            "authority": "none",
        })
    return {
        "problems": problems,
        "missing_monitoring_proposals": coverage_gaps,
        "fabricated": False,
        "authority": "none",
    }


def hidden_problem_collect(database, enrollment, observations, existing_alert_rules=None, now=None):
    if observations is None:
        return {
            "status": "unavailable",
            "reason": "live_collector_not_configured",
            "authority": "none",
            "fabricated": False,
        }
    now = time.time() if now is None else now
    result = detect_hidden_problems(enrollment, observations, existing_alert_rules)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS hidden_problem_latest (scope TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed,result FROM hidden_problem_latest WHERE scope=?", ("global",)).fetchone()
        if prior and prior[0] >= now:
            try:
                return json.loads(prior[1])
            except (TypeError, ValueError, json.JSONDecodeError):
                return {"problems": [], "missing_monitoring_proposals": [], "authority": "none", "fabricated": False, "status": "unavailable"}
        db.execute(
            "INSERT OR REPLACE INTO hidden_problem_latest VALUES (?,?,?)",
            ("global", now, json.dumps(result)),
        )
    return result


def hidden_problem_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='hidden_problem_latest'").fetchone():
            return {"problems": [], "missing_monitoring_proposals": [], "authority": "none", "fabricated": False}
        row = db.execute("SELECT observed,result FROM hidden_problem_latest WHERE scope=? LIMIT 1", ("global",)).fetchone()
    if not row:
        return {"problems": [], "missing_monitoring_proposals": [], "authority": "none", "fabricated": False}
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 3600:
        value["status"] = "stale"
    value["authority"] = "none"
    value["fabricated"] = False
    value["observed"] = stamp
    return value


def hidden_problem_detection_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_HIDDEN_PROBLEM_ENABLED") == "1":
                hidden_problem_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_HIDDEN_PROBLEM_ENROLLMENT", "[]")),
                    live_payload_or_skip("INFRAOPS_HIDDEN_PROBLEM_TEST_INJECT", "INFRAOPS_HIDDEN_PROBLEM_OBSERVATIONS", "{}"),
                    json.loads(os.environ.get("INFRAOPS_HIDDEN_PROBLEM_ALERT_RULES", "[]")),
                )
        except Exception as exc:
            log_worker_failure('hidden_problem_detection', exc)
        time.sleep(120)
