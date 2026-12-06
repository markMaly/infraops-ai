"""F82: Technitium DNS1/DNS2 fleet intelligence. Compare only; never blind overwrite."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json
import json
import re
import sqlite3
import time
from contextlib import closing

COMPARE_FIELDS = (
    "zones",
    "blocklists",
    "forwarders",
    "resolver_settings",
    "doh_enabled",
    "dot_enabled",
    "certificate_ok",
    "cache_policy",
)


def technitium_fleet_enrollment(entries):
    if not isinstance(entries, list) or len(entries) != 2:
        raise ValueError("Technitium fleet requires exactly dns1 and dns2")
    result, roles = [], set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"device", "role", "endpoint"}:
            raise ValueError("Invalid Technitium fleet target")
        device, role, endpoint = entry["device"], entry["role"], entry["endpoint"]
        if role not in ("dns1", "dns2") or role in roles:
            raise ValueError("Invalid or duplicate DNS role")
        if not isinstance(device, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", device):
            raise ValueError("Invalid Technitium device")
        if not isinstance(endpoint, str) or not endpoint.startswith("https://") or len(endpoint) > 256:
            raise ValueError("Invalid Technitium endpoint")
        roles.add(role)
        result.append(dict(entry))
    if roles != {"dns1", "dns2"}:
        raise ValueError("Both dns1 and dns2 required")
    return result


def compare_fleet(observations):
    if not isinstance(observations, dict) or set(observations) < {"dns1", "dns2"}:
        raise ValueError("Invalid fleet observations")
    a, b = observations["dns1"], observations["dns2"]
    if not isinstance(a, dict) or not isinstance(b, dict):
        raise ValueError("Invalid member observation")
    drift = []
    for field in COMPARE_FIELDS:
        if a.get(field) != b.get(field):
            drift.append({"field": field, "dns1": a.get(field), "dns2": b.get(field)})
    availability = {
        "dns1": a.get("available") is True,
        "dns2": b.get("available") is True,
    }
    latency = {
        "dns1": a.get("latency_ms") if type(a.get("latency_ms")) in (int, float) else None,
        "dns2": b.get("latency_ms") if type(b.get("latency_ms")) in (int, float) else None,
    }
    verified = [role for role, ok in availability.items() if ok]
    sync_proposals = []
    for item in drift:
        # Staged proposal only; never select a target that would leave zero verified DNS.
        if len(verified) < 1:
            continue
        source = verified[0]
        target = "dns2" if source == "dns1" else "dns1"
        if not availability.get(target):
            # Prefer repairing unavailable side from verified peer as proposal only.
            sync_proposals.append({
                "field": item["field"],
                "source": source,
                "target": target,
                "automatic": False,
                "blind_overwrite": False,
                "preserve_verified_dns": True,
            })
        elif len(verified) == 2:
            sync_proposals.append({
                "field": item["field"],
                "source": "operator_choice",
                "target": "either",
                "automatic": False,
                "blind_overwrite": False,
                "preserve_verified_dns": True,
            })
    return {
        "drift": drift,
        "availability": availability,
        "latency_ms": latency,
        "query_failures": {
            "dns1": a.get("query_failures"),
            "dns2": b.get("query_failures"),
        },
        "sync_proposals": sync_proposals,
        "automatic_sync": False,
        "blind_overwrite": False,
        "preserve_verified_dns": True,
        "authority": "none",
    }


def technitium_fleet_collect(database, enrollment, observations, now=None):
    if observations is None:
        return {
            "status": "unavailable",
            "reason": "live_collector_not_configured",
            "authority": "none",
            "fabricated": False,
        }
    now = time.time() if now is None else now
    technitium_fleet_enrollment(enrollment)
    result = compare_fleet(observations)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS technitium_fleet_latest (id INTEGER PRIMARY KEY CHECK(id=1), observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed,result FROM technitium_fleet_latest WHERE id=1").fetchone()
        # REM-008: always return an explicit result (never None).
        if prior and prior[0] >= now:
            try:
                return json.loads(prior[1])
            except (TypeError, ValueError, json.JSONDecodeError):
                return result
        db.execute("INSERT OR REPLACE INTO technitium_fleet_latest VALUES (1,?,?)", (now, json.dumps(result)))
    return result


def technitium_fleet_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='technitium_fleet_latest'").fetchone():
            return {"fleet": None, "authority": "none", "automatic_sync": False, "blind_overwrite": False}
        row = db.execute("SELECT observed,result FROM technitium_fleet_latest WHERE id=1").fetchone()
    if not row:
        return {"fleet": None, "authority": "none", "automatic_sync": False, "blind_overwrite": False}
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 1200:
        value["status"] = "stale"
    value["authority"] = "none"
    return {"fleet": value, "observed": stamp, "authority": "none", "automatic_sync": False, "blind_overwrite": False}


def technitium_fleet_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_TECHNITIUM_FLEET_ENABLED") == "1":
                technitium_fleet_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_TECHNITIUM_FLEET_ENROLLMENT", "[]")),
                    live_payload_or_skip("INFRAOPS_TECHNITIUM_FLEET_TEST_INJECT", "INFRAOPS_TECHNITIUM_FLEET_OBSERVATIONS", "{}"),
                )
        except Exception as exc:
            log_worker_failure('technitium_fleet', exc)
        time.sleep(120)
