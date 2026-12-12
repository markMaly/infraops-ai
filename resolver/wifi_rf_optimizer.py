"""F71: advisory RF/roaming recommendations from observed Zyxel evidence. Never auto-applies changes."""
from .worker_diagnostics import log_worker_failure
import json
import re
import sqlite3
import time
from contextlib import closing

IOT_BAND = "band24"


def wifi_rf_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 16:
        raise ValueError("Invalid RF enrollment")
    result = []
    seen = set()
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"site", "protect_iot", "iot_macs"}:
            raise ValueError("Invalid RF target")
        site, protect, macs = entry["site"], entry["protect_iot"], entry["iot_macs"]
        if not isinstance(site, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", site) or site in seen:
            raise ValueError("Invalid RF site")
        if type(protect) is not bool or not isinstance(macs, list) or len(macs) > 128:
            raise ValueError("Invalid IoT protection enrollment")
        cleaned = []
        for mac in macs:
            if not isinstance(mac, str) or not re.fullmatch(r"[0-9A-Fa-f]{2}([:\-][0-9A-Fa-f]{2}){5}", mac):
                raise ValueError("Invalid IoT MAC")
            cleaned.append(mac.upper().replace("-", ":"))
        if len(set(cleaned)) != len(cleaned):
            raise ValueError("Duplicate IoT MAC")
        seen.add(site)
        result.append({"site": site, "protect_iot": protect, "iot_macs": cleaned})
    return result


def _band_stats(clients, band):
    rows = [c for c in clients if c.get("band") == band]
    rssi = [c["rssi"] for c in rows if type(c.get("rssi")) in (int, float)]
    channels = {}
    for c in rows:
        ch = c.get("channel")
        if type(ch) is int:
            channels[ch] = channels.get(ch, 0) + 1
    return {
        "band": band,
        "clients": len(rows),
        "avg_rssi": round(sum(rssi) / len(rssi), 1) if rssi else None,
        "weak_clients": sum(1 for v in rssi if v <= -80),
        "channel_counts": channels,
    }


def wifi_rf_recommendations(site_snapshot, enrollment_entry):
    """Produce recommendations only. No configuration writes."""
    clients = site_snapshot.get("clients") if isinstance(site_snapshot.get("clients"), list) else []
    access_points = site_snapshot.get("access_points") if isinstance(site_snapshot.get("access_points"), list) else []
    stats_24 = _band_stats(clients, "band24")
    stats_5 = _band_stats(clients, "band5")
    recommendations = []
    affected = []

    # AUD-041 / BUG-205 parity: client count alone is density, not RF congestion.
    for stats in (stats_24, stats_5):
        dense = [(ch, n) for ch, n in stats["channel_counts"].items() if n >= 10]
        if dense:
            dense.sort(key=lambda x: x[1], reverse=True)
            recommendations.append({
                "action": "monitor_client_density",
                "band": stats["band"],
                "reason": "high_client_density",
                "evidence": {"dense": dense[:3], "distribution": stats["channel_counts"]},
                "automatic": False,
            })
    # Congestion requires measured airtime utilization + retries (same bar as Zyxel).
    for c in clients:
        if not isinstance(c, dict):
            continue
        util = c.get("airtime_utilization") if c.get("airtime_utilization") is not None else c.get("utilization")
        retries = c.get("retry_rate")
        if type(util) in (int, float) and util >= 0.7 and type(retries) in (int, float) and retries >= 0.2:
            recommendations.append({
                "action": "channel_selection",
                "band": c.get("band"),
                "reason": "congested_channel_observed",
                "evidence": {
                    "channel": c.get("channel"),
                    "utilization": util,
                    "retry_rate": retries,
                },
                "automatic": False,
            })
            break

    if stats_5["weak_clients"] and stats_5["clients"]:
        recommendations.append({
            "action": "transmit_power_or_placement",
            "band": "band5",
            "reason": "weak_5ghz_coverage",
            "evidence": {"weak_clients": stats_5["weak_clients"], "avg_rssi": stats_5["avg_rssi"]},
            "automatic": False,
        })

    sticky = [
        c for c in clients
        if type(c.get("rssi")) in (int, float) and c["rssi"] <= -78 and (c.get("band") == "band5" or c.get("status") == "ONLINE")
    ]
    if sticky:
        recommendations.append({
            "action": "roaming_minimum_rssi",
            "reason": "sticky_client_candidates",
            "evidence": {"count": len(sticky)},
            "automatic": False,
        })
        affected.extend({"mac": c.get("mac"), "band": c.get("band"), "rssi": c.get("rssi")} for c in sticky[:20])

    if enrollment_entry.get("protect_iot"):
        iot = set(enrollment_entry.get("iot_macs") or [])
        iot_on_5 = [c for c in clients if c.get("mac") in iot and c.get("band") == "band5"]
        recommendations.append({
            "action": "protect_2_4ghz_iot",
            "reason": "iot_devices_enrolled",
            "evidence": {
                "iot_count": len(iot),
                "iot_observed_on_5ghz": len(iot_on_5),
                "note": "Do not disable 2.4 GHz or force band steering for enrolled IoT MACs",
            },
            "automatic": False,
        })
        if iot_on_5:
            affected.extend({"mac": c.get("mac"), "impact": "band_steering_may_break_iot"} for c in iot_on_5[:20])

    # REM-005: align with Zyxel — unknown status is not an outage.
    _online = frozenset(("ONLINE", "online", "Online"))
    _offline = frozenset(("OFFLINE", "offline", "Offline", "DOWN", "down"))
    offline, unknown = [], []
    for ap in access_points:
        status = ap.get("status")
        if not isinstance(status, str) or not status.strip():
            unknown.append(ap)
            continue
        if status in _offline or status.upper() == "OFFLINE":
            offline.append(ap)
        elif status not in _online and status.upper() != "ONLINE":
            unknown.append(ap)
    if offline:
        recommendations.append({
            "action": "verify_ap_power_and_uplink",
            "reason": "access_point_outage",
            "evidence": {"offline": offline[:8]},
            "automatic": False,
        })
    if unknown:
        recommendations.append({
            "action": "recollect_ap_status",
            "reason": "access_point_status_unknown",
            "evidence": {"unknown": unknown[:8]},
            "automatic": False,
        })

    return {
        "site": enrollment_entry["site"],
        "band_summary": {"band24": stats_24, "band5": stats_5},
        "recommendations": recommendations,
        "affected_devices": affected[:50],
        "authority": "none",
        "automatic_apply": False,
        "requires": ["supported_adapter", "explicit_authorization", "verified_management_connectivity"],
    }


def wifi_rf_collect(database, enrollment, zyxel_snapshot, now=None):
    now = time.time() if now is None else now
    specs = wifi_rf_enrollment(enrollment)
    sites_list = [s for s in (zyxel_snapshot or {}).get("sites", []) if isinstance(s, dict)]
    # RES-006: enrollment site may match Zyxel device id or site_id.
    by_device = {s.get("device"): s for s in sites_list}
    by_site = {s.get("site_id"): s for s in sites_list}
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS wifi_rf_latest (site TEXT PRIMARY KEY, observed REAL, result TEXT)")
    active = set()
    for spec in specs:
        active.add(spec["site"])
        snap = by_device.get(spec["site"]) or by_site.get(spec["site"])
        # REM-005: never invent RF advice from non-actionable / stale Zyxel snapshots.
        # RES-007: invalidate prior advice when live evidence is no longer actionable.
        if not isinstance(snap, dict) or snap.get("actionable") is not True or snap.get("historical_only") is True:
            # NEW-006: clear advice (not just age stamp) when Zyxel is non-actionable.
            cleared = {
                "site": spec["site"],
                "recommendations": [],
                "affected_devices": [],
                "authority": "none",
                "automatic_apply": False,
                "status": "stale",
                "historical_only": True,
            }
            with closing(sqlite3.connect(database)) as db, db:
                db.execute(
                    "INSERT OR REPLACE INTO wifi_rf_latest VALUES (?,?,?)",
                    (spec["site"], now - 1801, json.dumps(cleared)),
                )
            continue
        result = wifi_rf_recommendations(snap, spec)
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute("SELECT observed FROM wifi_rf_latest WHERE site=?", (spec["site"],)).fetchone()
            if prior and prior[0] >= now:
                continue
            db.execute("INSERT OR REPLACE INTO wifi_rf_latest VALUES (?,?,?)", (spec["site"], now, json.dumps(result)))
    with closing(sqlite3.connect(database)) as db, db:
        for (site,) in db.execute("SELECT site FROM wifi_rf_latest").fetchall():
            if site not in active:
                db.execute("DELETE FROM wifi_rf_latest WHERE site=? AND observed<=?", (site, now))


def wifi_rf_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='wifi_rf_latest'").fetchone():
            return {"sites": [], "authority": "none", "automatic_apply": False}
        rows = db.execute("SELECT site,observed,result FROM wifi_rf_latest ORDER BY site LIMIT 16").fetchall()
    out = []
    for site, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 1800:
            # NEW-006: stale RF advice must not keep recommendations actionable.
            value = {
                **value,
                "status": "stale",
                "historical_only": True,
                "recommendations": [],
                "affected_devices": [],
            }
        value["automatic_apply"] = False
        value["authority"] = "none"
        out.append({"site": site, "observed": stamp, **value})
    return {"sites": out, "authority": "none", "automatic_apply": False}


def wifi_rf_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_WIFI_RF_ENABLED") == "1":
                snap = zyxel_wifi_snapshot(DB) if os.environ.get("INFRAOPS_ZYXEL_WIFI_ENABLED") == "1" else {"sites": []}
                wifi_rf_collect(DB, json.loads(os.environ.get("INFRAOPS_WIFI_RF_ENROLLMENT", "[]")), snap)
        except Exception as exc:
            log_worker_failure('wi_fi_rf_optimizer', exc)
        time.sleep(300)
