"""F82: Technitium DNS1/DNS2 fleet intelligence. Compare only; never blind overwrite."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json
from .dns_live_probe import dns_live_observations
import json
import math
import re
from urllib.parse import urlsplit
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
    result, roles, devices, endpoints = [], set(), set(), set()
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
        url=urlsplit(endpoint)
        if not url.hostname or url.username is not None or url.password is not None or url.query or url.fragment:
            raise ValueError("Invalid Technitium endpoint identity")
        identity=(url.hostname.lower().rstrip("."),url.port or 443)
        if device.lower() in devices or identity in endpoints:
            raise ValueError("DNS peers must have distinct enrolled identities")
        devices.add(device.lower())
        endpoints.add(identity)
        roles.add(role)
        result.append(dict(entry))
    if roles != {"dns1", "dns2"}:
        raise ValueError("Both dns1 and dns2 required")
    return result


def compare_fleet(observations, now=None):
    now=time.time() if now is None else now
    if not isinstance(observations, dict) or set(observations) != {"dns1", "dns2"}:
        raise ValueError("Invalid fleet observations")
    a, b = observations["dns1"], observations["dns2"]
    if not isinstance(a, dict) or not isinstance(b, dict):
        raise ValueError("Invalid member observation")
    drift = []
    for field in COMPARE_FIELDS:
        if field in a and field in b and a[field] is not None and b[field] is not None and a[field] != b[field]:
            drift.append({"field": field, "dns1": a.get(field), "dns2": b.get(field)})
    def fresh(obs):
        stamp=obs.get("observed")
        return type(stamp) in (int,float) and math.isfinite(stamp) and -5<=now-stamp<=120
    availability = {
        role: obs.get("available") if fresh(obs) and type(obs.get("available")) is bool else None
        for role,obs in observations.items()
    }
    # Management API reachability alone does not establish DNS/DoH service health.
    verified=[role for role,obs in observations.items() if availability[role] is True and obs.get("independent_dns_health") is True]
    source_times={role:obs.get("observed") if fresh(obs) else None for role,obs in observations.items()}
    latency = {
        "dns1": a.get("latency_ms") if type(a.get("latency_ms")) in (int, float) else None,
        "dns2": b.get("latency_ms") if type(b.get("latency_ms")) in (int, float) else None,
    }
    sync_proposals = []
    for item in drift:
        # Staged proposal only; never select a target that would leave zero verified DNS.
        if len(verified) < 1 or any(v is None for v in source_times.values()):
            continue
        source = verified[0]
        target = "dns2" if source == "dns1" else "dns1"
        if availability.get(target) is False:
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
        "verified_dns": verified,
        "source_times": source_times,
        "latency_ms": latency,
        "dns_transports": {role:obs.get("dns_transports") if fresh(obs) else None for role,obs in observations.items()},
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
    now = time.time() if now is None else now
    technitium_fleet_enrollment(enrollment)
    result = compare_fleet(observations,now) if observations is not None else {
        "status":"unavailable","reason":"live_collector_not_configured",
        "availability":{"dns1":None,"dns2":None},"verified_dns":[],
        "sync_proposals":[],"automatic_sync":False,"authority":"none","fabricated":False
    }
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS technitium_fleet_latest (id INTEGER PRIMARY KEY CHECK(id=1), observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed,result FROM technitium_fleet_latest WHERE id=1").fetchone()
        # REM-008: always return an explicit result (never None).
        if prior and prior[0] >= now:
            try:
                return json.loads(prior[1])
            except (TypeError, ValueError, json.JSONDecodeError):
                return {"status":"unavailable","verified_dns":[],"sync_proposals":[],"authority":"none"}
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
    times=value.get("source_times",{})
    if value.get("status")!="unavailable" and (not -5<=now-stamp<=120 or any(type(times.get(role)) not in (int,float) or not -5<=now-times[role]<=120 for role in ("dns1","dns2"))):
        value["status"]="stale"
        value["availability"]={"dns1":None,"dns2":None}
        value["verified_dns"]=[]
        value["sync_proposals"]=[]
    value["authority"] = "none"
    return {"fleet": value, "observed": stamp, "authority": "none", "automatic_sync": False, "blind_overwrite": False}


def technitium_fleet_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_TECHNITIUM_FLEET_ENABLED") == "1":
                enrollment=technitium_fleet_enrollment(json.loads(os.environ.get("INFRAOPS_TECHNITIUM_FLEET_ENROLLMENT","[]")))
                observations=live_payload_or_skip("INFRAOPS_TECHNITIUM_FLEET_TEST_INJECT","INFRAOPS_TECHNITIUM_FLEET_OBSERVATIONS","{}")
                if observations is None and os.environ.get("INFRAOPS_DNS_LIVE_PROBE_ENABLED")=="1":
                    try:
                        observations=dns_live_observations(json.loads(os.environ.get("INFRAOPS_DNS_LIVE_PROBE_ENROLLMENT","[]")))
                        if any(observations[r["role"]]["device"]!=r["device"] for r in enrollment):
                            raise ValueError("Probe device enrollment mismatch")
                    except Exception:
                        observations=None
                technitium_fleet_collect(DB,enrollment,observations)
        except Exception as exc:
            log_worker_failure('technitium_fleet', exc)
        time.sleep(120)
