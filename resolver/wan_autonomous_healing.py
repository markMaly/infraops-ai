"""F153–F158: autonomous WAN diagnosis/recovery foundations over wan_recovery + multiwan_intelligence.

Never creates a competing Multi-WAN controller. Never replays queued physical writes offline.
"""
from .worker_diagnostics import log_worker_failure
import json
import re
import sqlite3
import time
from contextlib import closing

from .wan_recovery import wan_recovery_diagnose, wan_recovery_enrollment
from .multiwan_intelligence import evaluate_path_quality, multiwan_enrollment

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def wan_failure_diagnosis(binding, probes, components):
    """F153: multi-destination WAN failure origin — one ping is insufficient.

    BUG-217/218: require unique independent probe identities; return competing
    hypotheses instead of first-truthy cause selection.
    AUD-007/010: enforce observation age, clock skew, monotonic stream order,
    and path/source binding — same destination over different paths is not
    multiple independent destinations for one WAN outage proof.
    """
    if not isinstance(probes, list) or len(probes) < 2 or len(probes) > 16:
        raise ValueError("At least two independent destinations required")
    if not isinstance(components, dict):
        raise ValueError("Invalid components")
    import math
    import os
    try:
        max_age = float(os.environ.get("INFRAOPS_WAN_PROBE_MAX_AGE_S", "120"))
    except (TypeError, ValueError):
        max_age = 120.0
    if not math.isfinite(max_age) or max_age <= 0:
        max_age = 120.0
    try:
        max_future = float(os.environ.get("INFRAOPS_WAN_PROBE_MAX_FUTURE_SKEW_S", "5"))
    except (TypeError, ValueError):
        max_future = 5.0
    if not math.isfinite(max_future) or max_future < 0:
        max_future = 5.0
    # Prefer explicit evaluation time; else snapshot-relative newest probe stamp.
    now = components.get("now")
    if type(now) not in (int, float) or not math.isfinite(now):
        stamps = [
            p.get("observed")
            for p in probes
            if isinstance(p, dict) and type(p.get("observed")) in (int, float) and math.isfinite(p.get("observed"))
        ]
        now = max(stamps) if stamps else time.time()
    valid = []
    seen = set()
    last_stamp_by_stream = {}
    for p in probes:
        if not isinstance(p, dict) or p.get("ok") not in (True, False):
            continue
        dest = p.get("destination")
        # AUD-010: normalize destination; path/source/routing are binding, not dest identity.
        path = p.get("path_id") or p.get("source_interface") or p.get("routing_table")
        expected_wan = p.get("expected_wan") or p.get("wan_id")
        if not isinstance(dest, str) or not _ID.fullmatch(dest):
            continue
        if path is not None and (not isinstance(path, str) or not _ID.fullmatch(path)):
            continue
        if expected_wan is not None and (not isinstance(expected_wan, str) or not _ID.fullmatch(expected_wan)):
            continue
        key = (dest, path, expected_wan)
        if key in seen:
            continue
        # BUG-236 / AUD-007: missing/non-finite/stale/future timestamps fail closed.
        stamp = p.get("observed")
        if type(stamp) not in (int, float) or not math.isfinite(stamp):
            continue
        age = now - stamp
        if age > max_age or stamp > now + max_future:
            continue
        stream = (path, expected_wan)
        prior = last_stamp_by_stream.get(stream)
        if prior is not None and stamp < prior:
            continue  # reject replay / out-of-order within a probe stream
        last_stamp_by_stream[stream] = stamp
        seen.add(key)
        enriched = dict(p)
        enriched["_observed_source"] = stamp
        valid.append(enriched)
    # AUD-010: cross-WAN comparison requires distinct destinations on the same WAN binding,
    # not the same destination counted once per path.
    dest_by_wan = {}
    for p in valid:
        wan_key = p.get("expected_wan") or p.get("path_id") or p.get("source_interface") or "_unbound"
        dest_by_wan.setdefault(wan_key, set()).add(p.get("destination"))
    independent_enough = any(len(dests) >= 2 for dests in dest_by_wan.values()) or (
        len({p.get("destination") for p in valid}) >= 2 and len(dest_by_wan) == 1
    )
    if len(valid) < 2 or not independent_enough:
        return {
            "origin": "insufficient_evidence",
            "reason": "independent_probes_required",
            "authority": "none",
            "automatic_write": False,
        }
    failed = sum(1 for p in valid if p.get("ok") is False)
    ok = sum(1 for p in valid if p.get("ok") is True)
    if failed == 1 and ok >= 1:
        return {
            "origin": "insufficient_evidence",
            "reason": "single_probe_failure_not_outage",
            "authority": "none",
            "automatic_write": False,
        }
    hypotheses = [name for name in ("starlink", "teltonika", "mikrotik_routing", "physical_wan", "dns", "nat", "conntrack", "external", "local_client") if components.get(name) is True]
    if len(hypotheses) > 1:
        return {
            "origin": "ambiguous",
            "hypotheses": hypotheses,
            "probe_failures": failed,
            "probe_ok": ok,
            "authority": "none",
            "automatic_write": False,
        }
    if len(hypotheses) == 1:
        return {"origin": hypotheses[0], "probe_failures": failed, "probe_ok": ok, "authority": "none", "automatic_write": False}
    diagnosed = wan_recovery_diagnose(binding, components.get("snapshot") or [], components.get("lan") or {})
    return {"origin": diagnosed.get("status", "unknown"), "detail": diagnosed, "authority": "none", "automatic_write": False}


def starlink_degradation(observation, enrolled_actions=None):
    """F154: Starlink degradation vs local Ethernet/router — no continuous reboot on loss."""
    obs = observation if isinstance(observation, dict) else {}
    enrolled_actions = enrolled_actions if isinstance(enrolled_actions, list) else []
    if any(not isinstance(a, str) or not _ID.fullmatch(a) for a in enrolled_actions):
        raise ValueError("Invalid enrolled actions")
    if "continuous_reboot" in enrolled_actions:
        raise ValueError("Continuous Starlink reboot is not an allowed enrolled action")
    import math
    def _finite(value):
        return type(value) in (int, float) and math.isfinite(value)
    loss = obs.get("packet_loss")
    temporary = _finite(loss) and 0 < loss < 0.3 and obs.get("outage") is not True
    local = obs.get("ethernet_ok") is False or obs.get("router_ok") is False
    return {
        "reachability": obs.get("reachability"),
        "latency_ms": obs.get("latency_ms") if _finite(obs.get("latency_ms")) else None,
        "packet_loss": loss if _finite(loss) else None,
        "throughput_mbps": obs.get("throughput_mbps") if _finite(obs.get("throughput_mbps")) else None,
        "obstruction": obs.get("obstruction"),
        "terminal_available": obs.get("terminal_available"),
        "router_available": obs.get("router_available"),
        "classification": "local_ethernet_or_router" if local else ("temporary_satellite_degradation" if temporary else ("outage" if obs.get("outage") is True else "unknown")),
        "continuous_reboot": False,
        "allowed_actions": [a for a in enrolled_actions if a != "reboot"],
        "authority": "none",
        "automatic_write": False,
    }


def teltonika_recovery(enrollment_entry, observation):
    """F155: RutOS mobile recovery — prefer reconnection before modem restart; protect active WAN."""
    if not isinstance(enrollment_entry, dict) or set(enrollment_entry) != {"device", "model", "capabilities"}:
        raise ValueError("Invalid Teltonika enrollment")
    device, model, caps = enrollment_entry["device"], enrollment_entry["model"], enrollment_entry["capabilities"]
    if not isinstance(device, str) or not _ID.fullmatch(device):
        raise ValueError("Invalid device")
    if not isinstance(model, str) or not 1 <= len(model) <= 64:
        raise ValueError("Invalid model")
    if not isinstance(caps, list) or not caps or any(c not in ("reconnect_data", "modem_restart", "read_status") for c in caps):
        raise ValueError("Invalid capabilities")
    obs = observation if isinstance(observation, dict) else {}
    kind = "unknown"
    if obs.get("signal_weak") is True:
        kind = "weak_cellular_signal"
    elif obs.get("operator_outage") is True:
        kind = "operator_outage"
    elif obs.get("registration_failed") is True:
        kind = "modem_registration_failure"
    elif obs.get("data_session_failed") is True:
        kind = "data_session_failure"
    elif obs.get("ethernet_failed") is True:
        kind = "ethernet_failure"
    elif obs.get("routing_incorrect") is True:
        kind = "incorrect_routing"
    action = None
    if kind == "data_session_failure" and "reconnect_data" in caps:
        action = "reconnect_data"
    elif kind == "modem_registration_failure" and "modem_restart" in caps and obs.get("primary_wan_protected") is True:
        action = "modem_restart"
    return {
        "device": device,
        "model": model,
        "metrics": {k: obs.get(k) for k in ("rsrp", "rsrq", "sinr", "technology", "sim_status", "apn_state", "modem_uptime")},
        "failure_kind": kind,
        "preferred_action": action,
        "modem_restart_first": False,
        "primary_wan_protected": obs.get("primary_wan_protected") is True,
        "authority": "none",
        "automatic_write": False,
    }


def multiwan_failover_verify(enrollment, starlink_failed, teltonika_available, observations):
    """F156: verify Multi-WAN V10 behavior — no competing controller."""
    paths = multiwan_enrollment(enrollment)
    if starlink_failed is not True and starlink_failed is not False:
        raise ValueError("Invalid starlink_failed")
    if teltonika_available is not True and teltonika_available is not False:
        raise ValueError("Invalid teltonika_available")
    obs = observations if isinstance(observations, dict) else {}
    independent = obs.get("independent_failure_evidence") is True
    routing = obs.get("routing_via_backup") is True
    internet = obs.get("internet_via_backup") is True
    dns = obs.get("dns_ok") is True
    management = obs.get("management_ok") is True
    duration = obs.get("failover_duration_s") if type(obs.get("failover_duration_s")) in (int, float) else None
    failback_stable = obs.get("starlink_stable_for_failback") is True
    # BUG-237: missing/"false" hysteresis must not fail open.
    hysteresis_ok = obs.get("hysteresis_respected") is True
    return {
        "paths": sorted(paths),
        "starlink_failed": starlink_failed,
        "independent_failure_confirmed": independent,
        "teltonika_available": teltonika_available,
        "routing_via_backup": routing,
        "internet_via_backup": internet,
        "dns_ok": dns,
        "management_ok": management,
        "failover_duration_s": duration,
        "failback_ready": failback_stable and hysteresis_ok,
        "repeated_switching_prevented": hysteresis_ok,
        "competing_controller": False,
        "authority": "none",
        "automatic_write": False,
    }


def wan_performance_recovery(metrics, enrolled_plans=None):
    """F157: degraded-but-online WAN — AI alone cannot modify queues."""
    quality = evaluate_path_quality(metrics if isinstance(metrics, dict) else {})
    enrolled_plans = enrolled_plans if isinstance(enrolled_plans, list) else []
    if any(not isinstance(p, str) or not _ID.fullmatch(p) for p in enrolled_plans):
        raise ValueError("Invalid enrolled plans")
    detections = []
    m = metrics if isinstance(metrics, dict) else {}
    for key in ("packet_loss", "jitter_ms", "latency_ms", "saturation", "queue_drops", "upload_congestion", "bufferbloat"):
        if m.get(key) is True or (type(m.get(key)) in (int, float) and m[key] > 0 and key in ("packet_loss", "jitter_ms", "latency_ms", "queue_drops")):
            if key == "latency_ms" and m[key] < 100:
                continue
            if key == "packet_loss" and m[key] < 0.01:
                continue
            detections.append(key)
    return {
        "quality": quality,
        "detections": detections,
        "accepted_plans": enrolled_plans,
        "ai_only_queue_modify": False,
        "authority": "none",
        "automatic_write": False,
    }


def complete_internet_outage(local_state, queued_writes=None):
    """F158: both WANs down — local-first; never replay queued physical writes."""
    state = local_state if isinstance(local_state, dict) else {}
    queued = queued_writes if isinstance(queued_writes, list) else []
    steps = [
        "local_infrastructure",
        "management_connectivity",
        "physical_wan",
        "existing_wan_config",
        "starlink_teltonika_diagnostics",
        "independent_verification",
    ]
    return {
        "priority": steps,
        "local_ok": state.get("local_ok") is True,
        "management_ok": state.get("management_ok") is True,
        "cloud_ai_required": False,
        "jira_required": False,
        "cloudflare_required": False,
        "sync_after_restore": True,
        "queued_writes": len(queued),
        "replay_queued_physical_writes": False,
        "authority": "none",
        "automatic_write": False,
    }


def wan_autonomous_collect(database, payload, now=None):
    unavailable=payload is None
    if unavailable:
        payload={}
    now = time.time() if now is None else now
    if not isinstance(payload, dict):
        raise ValueError("Invalid WAN payload")
    # Compose library diagnostics from injected observations; never authorize writes.
    diagnosis = payload.get("diagnosis")
    if diagnosis is None and isinstance(payload.get("probes"), list) and isinstance(payload.get("components"), dict):
        try:
            diagnosis = wan_failure_diagnosis(payload.get("binding") or {}, payload["probes"], payload["components"])
        except ValueError:
            diagnosis = {"origin": "insufficient_evidence", "authority": "none", "automatic_write": False}
    starlink = payload.get("starlink")
    if starlink is None and isinstance(payload.get("starlink_observation"), dict):
        try:
            starlink = starlink_degradation(
                payload["starlink_observation"],
                enrolled_actions=payload.get("starlink_actions"),
            )
        except ValueError:
            starlink = {"status": "invalid", "authority": "none", "automatic_write": False}
    teltonika = payload.get("teltonika")
    if teltonika is None and isinstance(payload.get("teltonika_observation"), dict):
        try:
            teltonika = teltonika_recovery(
                payload.get("teltonika_enrollment") or {},
                payload["teltonika_observation"],
            )
        except ValueError:
            teltonika = {"status": "invalid", "authority": "none", "automatic_write": False}
    failover = payload.get("failover")
    if failover is None and payload.get("starlink_failed") in (True, False) and payload.get("teltonika_available") in (True, False):
        try:
            failover = multiwan_failover_verify(
                payload.get("multiwan_enrollment") or [],
                payload["starlink_failed"],
                payload["teltonika_available"],
                payload.get("failover_observations") or {},
            )
        except ValueError:
            failover = {"status": "invalid", "authority": "none", "automatic_write": False}
    result = {
        "status":"unavailable" if unavailable else "observed",
        "diagnosis": diagnosis,
        "starlink": starlink,
        "teltonika": teltonika,
        "failover": failover,
        "performance": payload.get("performance"),
        "outage": payload.get("outage"),
        "competing_controller": False,
        "replay_queued_physical_writes": False,
        "automatic_write": False,
        "authority": "none",
    }
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS wan_autonomous_latest (scope TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed,result FROM wan_autonomous_latest WHERE scope=?", ("global",)).fetchone()
        # REM-007: monotonic skip must return durable snapshot, not the discarded payload.
        if prior and prior[0] >= now:
            try:
                return json.loads(prior[1])
            except (TypeError, ValueError, json.JSONDecodeError):
                return {
                    "authority": "none",
                    "competing_controller": False,
                    "replay_queued_physical_writes": False,
                    "status": "unavailable",
                }
        db.execute("INSERT OR REPLACE INTO wan_autonomous_latest VALUES (?,?,?)", ("global", now, json.dumps(result)))
    return result


def wan_autonomous_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='wan_autonomous_latest'").fetchone():
            return {"authority": "none", "competing_controller": False, "replay_queued_physical_writes": False}
        row = db.execute("SELECT observed,result FROM wan_autonomous_latest WHERE scope=? LIMIT 1", ("global",)).fetchone()
    if not row:
        return {"authority": "none", "competing_controller": False, "replay_queued_physical_writes": False}
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 1800:
        value["status"] = "stale"
        for field in ("diagnosis","starlink","teltonika","failover","performance","outage"):
            value[field]=None
    value["authority"] = "none"
    value["competing_controller"] = False
    value["replay_queued_physical_writes"] = False
    value["observed"] = stamp
    return value


def wan_autonomous_healing_worker():
    import os
    from .worker_inputs import live_payload_or_skip
    while True:
        try:
            if os.environ.get("INFRAOPS_WAN_AUTONOMOUS_ENABLED") == "1":
                wan_autonomous_collect(
                    DB,
                    live_payload_or_skip(
                        "INFRAOPS_WAN_AUTONOMOUS_TEST_INJECT",
                        "INFRAOPS_WAN_AUTONOMOUS_PAYLOAD",
                        "{}",
                    ),
                )
        except Exception as exc:
            log_worker_failure('wan_autonomous_healing', exc)
        time.sleep(120)
