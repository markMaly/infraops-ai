"""F150: MikroTik config drift repair — property-level only; never full RouterOS overwrite."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json, substantive_payload
import json
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PROPERTY_KINDS = frozenset((
    "firewall_rule",
    "vlan_membership",
    "bridge",
    "interface",
    "dns",
    "routing_rule",
    "routing_table",
    "queue",
))
HIGH_IMPACT = frozenset(("firewall_rule", "vlan_membership", "routing_rule", "routing_table"))


def mikrotik_config_drift_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 64:
        raise ValueError("Invalid config drift enrollment")
    result, seen = [], set()
    for entry in entries:
        required = {"device", "property_id", "kind", "reversible", "fenced", "accepted"}
        if not isinstance(entry, dict) or set(entry) != required:
            raise ValueError("Invalid drift property")
        device, pid, kind = entry["device"], entry["property_id"], entry["kind"]
        if any(not isinstance(v, str) or not _ID.fullmatch(v) for v in (device, pid)):
            raise ValueError("Invalid identity")
        if kind not in PROPERTY_KINDS:
            raise ValueError("Unsupported property kind")
        for flag in ("reversible", "fenced", "accepted"):
            if entry[flag] is not True and entry[flag] is not False:
                raise ValueError("Invalid " + flag)
        key = (device, pid)
        if key in seen:
            raise ValueError("Duplicate property")
        seen.add(key)
        result.append(dict(entry))
    return result


def evaluate_config_drift(enrollment, observed, approved):
    specs = mikrotik_config_drift_enrollment(enrollment)
    if not isinstance(observed, dict) or not isinstance(approved, dict):
        raise ValueError("Invalid observed/approved maps")
    repairs, blocked = [], []
    # Legacy flat evidence is keyed only by property_id. Never attribute the
    # same evidence to multiple routers when property names collide.
    counts = {}
    for spec in specs:
        key = spec["property_id"]
        counts[key] = counts.get(key, 0) + 1
    for spec in specs:
        key = spec["property_id"]
        if counts[key] > 1:
            blocked.append({"device": spec["device"], "property_id": key,
                            "kind": spec["kind"], "reason": "ambiguous_device_evidence",
                            "automatic_restore": False, "full_config_overwrite": False,
                            "authority": "none"})
            continue
        actual = observed.get(key)
        expect = approved.get(key)
        if actual is None or expect is None or actual == expect:
            continue
        item = {
            "device": spec["device"],
            "property_id": key,
            "kind": spec["kind"],
            "observed": actual,
            "approved": expect,
            "full_config_overwrite": False,
            "authority": "none",
        }
        if not (spec["accepted"] and spec["reversible"] and spec["fenced"]):
            blocked.append({**item, "reason": "not_accepted_reversible_fenced", "automatic_restore": False})
            continue
        if spec["kind"] in HIGH_IMPACT:
            blocked.append({**item, "reason": "change_approval_required", "automatic_restore": False, "requires_change_approval": True})
            continue
        repairs.append({**item, "automatic_restore": True, "requires_change_approval": False})
    return {
        "repairs": repairs,
        "blocked": blocked,
        "full_config_overwrite": False,
        "authority": "none",
        "automatic_write": False,
    }


def mikrotik_config_drift_collect(database, enrollment, observed, approved, now=None):
    now = time.time() if now is None else now
    result = evaluate_config_drift(enrollment, observed, approved)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS mikrotik_config_drift_latest (scope TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed,result FROM mikrotik_config_drift_latest WHERE scope=?", ("global",)).fetchone()
        if prior and prior[0] >= now:
            try:
                return json.loads(prior[1])
            except (TypeError, ValueError, json.JSONDecodeError):
                return {"repairs": [], "blocked": [], "authority": "none", "full_config_overwrite": False, "status": "unavailable"}
        db.execute("INSERT OR REPLACE INTO mikrotik_config_drift_latest VALUES (?,?,?)", ("global", now, json.dumps(result)))
    return result


def mikrotik_config_drift_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='mikrotik_config_drift_latest'").fetchone():
            return {"repairs": [], "blocked": [], "authority": "none", "full_config_overwrite": False}
        row = db.execute("SELECT observed,result FROM mikrotik_config_drift_latest WHERE scope=? LIMIT 1", ("global",)).fetchone()
    if not row:
        return {"repairs": [], "blocked": [], "authority": "none", "full_config_overwrite": False}
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 3600:
        value["status"] = "stale"
    value["authority"] = "none"
    value["full_config_overwrite"] = False
    value["observed"] = stamp
    return value


def mikrotik_config_drift_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_MIKROTIK_CONFIG_DRIFT_ENABLED") == "1":
                observed = live_payload_or_skip(
                    "INFRAOPS_MIKROTIK_CONFIG_DRIFT_TEST_INJECT",
                    "INFRAOPS_MIKROTIK_CONFIG_DRIFT_OBSERVED",
                    "{}",
                )
                approved = live_payload_or_skip(
                    "INFRAOPS_MIKROTIK_CONFIG_DRIFT_TEST_INJECT",
                    "INFRAOPS_MIKROTIK_CONFIG_DRIFT_APPROVED",
                    "{}",
                )
                if substantive_payload(observed) and approved is not None:
                    mikrotik_config_drift_collect(
                        DB,
                        env_json("INFRAOPS_MIKROTIK_CONFIG_DRIFT_ENROLLMENT", "[]"),
                        observed,
                        approved,
                    )
        except Exception as exc:
            log_worker_failure('mikrotik_config_drift', exc)
        time.sleep(300)
