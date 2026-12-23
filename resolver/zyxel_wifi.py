"""F70: Zyxel Nebula OpenAPI Wi-Fi intelligence. Official API only; capability discovery first."""
from .worker_diagnostics import log_worker_failure
import json
import re
import sqlite3
import ssl
import time
import urllib.request
from contextlib import closing
from urllib.parse import urlsplit

NEBULA_ORIGIN = "https://api.nebula.zyxel.com"
# Documented OpenAPI paths (https://zyxelnetworks.github.io/NebulaOpenAPI/).
SUPPORTED_READS = frozenset((
    "online-status",
    "ap-clients",
    "site-clients",
    "wlan-settings",
))


class ZyxelNoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):
        return None


def zyxel_wifi_enrollment(entries, integration_enrollment):
    if not isinstance(entries, list) or len(entries) > 8 or not isinstance(integration_enrollment, list):
        raise ValueError("Invalid Zyxel enrollment")
    result = []
    seen = set()
    for entry in entries:
        allowed = {"device", "site_id", "reads", "switch_bindings"}
        if not isinstance(entry, dict) or not {"device", "site_id", "reads"}.issubset(set(entry)) or set(entry) - allowed:
            raise ValueError("Invalid Zyxel target")
        device, site_id, reads = entry["device"], entry["site_id"], entry["reads"]
        if not isinstance(device, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}", device) or device in seen:
            raise ValueError("Invalid Zyxel device id")
        if not isinstance(site_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", site_id):
            raise ValueError("Invalid Nebula site id")
        if not isinstance(reads, list) or not 1 <= len(reads) <= 8 or len(set(reads)) != len(reads):
            raise ValueError("Invalid Zyxel read set")
        if any(r not in SUPPORTED_READS for r in reads):
            raise ValueError("Unsupported or undocumented Zyxel read")
        bindings = entry.get("switch_bindings") or {}
        if not isinstance(bindings, dict) or len(bindings) > 64:
            raise ValueError("Invalid switch bindings")
        cleaned_bindings = {}
        for ap_id, bind in bindings.items():
            if not isinstance(ap_id, str) or not re.fullmatch(r"[A-Za-z0-9_-]{1,64}", ap_id):
                raise ValueError("Invalid AP binding id")
            if not isinstance(bind, dict) or set(bind) != {"switch", "port"}:
                raise ValueError("Invalid AP binding")
            if not all(isinstance(bind[k], str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", bind[k]) for k in ("switch", "port")):
                raise ValueError("Invalid AP binding target")
            cleaned_bindings[ap_id] = dict(bind)
        matches = [e for e in integration_enrollment if e.get("integration") == "zyxel_nebula" and e.get("device") == device]
        if len(matches) != 1:
            raise ValueError("Zyxel requires unique trusted integration enrollment")
        origin = matches[0]["endpoint"]
        parsed = urlsplit(origin)
        if parsed.scheme != "https" or parsed.hostname != "api.nebula.zyxel.com" or parsed.port not in (None, 443):
            raise ValueError("Zyxel enrollment must use official Nebula API origin")
        if parsed.username or parsed.password or parsed.query or parsed.fragment or parsed.path not in ("", "/"):
            raise ValueError("Invalid enrolled Nebula origin")
        seen.add(device)
        result.append({
            "device": device,
            "site_id": site_id,
            "reads": list(reads),
            "endpoint": origin.rstrip("/"),
            "ca_file": matches[0].get("ca_file"),
            "switch_bindings": cleaned_bindings,
        })
    return result


def zyxel_discover_capabilities(reads):
    """Report only enrolled documented reads; never invent private endpoints."""
    available = [r for r in reads if r in SUPPORTED_READS]
    return {
        "documented_reads": sorted(SUPPORTED_READS),
        "enrolled_reads": available,
        "limitations": [] if available else ["No documented Nebula reads enrolled"],
        "undocumented_endpoints": False,
        "authority": "none",
    }


# Transport RO: GET reads, plus documented Nebula attribute-list POST-as-read.
_ZYXEL_GET_READS = frozenset(("online-status", "wlan-settings"))
_ZYXEL_POST_READS = frozenset(("ap-clients", "site-clients"))
_ZYXEL_METHOD_ALLOW = frozenset(("GET", "POST"))


def _zyxel_read_kind(path):
    """Return the documented Nebula read name, or None if the path is not a read."""
    if not isinstance(path, str):
        return None
    bare = path.split("?", 1)[0]
    for name in ("ap-clients", "site-clients", "online-status", "wlan-settings"):
        if bare.endswith("/" + name):
            return name
    return None


def zyxel_wifi_request(spec, profile, path, body=None, method="GET"):
    if profile["endpoint"].rstrip("/") != spec["endpoint"]:
        raise ValueError("Credential origin differs from enrollment")
    if not path.startswith("/v1/nebula/") and not path.startswith("/v2/nebula/"):
        raise ValueError("Path outside Nebula OpenAPI")
    verb = str(method or "GET").upper()
    if verb not in _ZYXEL_METHOD_ALLOW:
        raise ValueError("Zyxel transport method not allowlisted")
    kind = _zyxel_read_kind(path)
    if kind is None:
        raise ValueError("Zyxel path is not a documented read")
    if verb == "GET":
        if kind not in _ZYXEL_GET_READS or body is not None:
            raise ValueError("Zyxel GET read rejected")
    else:
        if kind not in _ZYXEL_POST_READS:
            raise ValueError("Zyxel POST allowed only for documented attribute-list reads")
        if not isinstance(body, list):
            raise ValueError("Zyxel POST read requires attribute list body")
    context = ssl.create_default_context(cafile=spec.get("ca_file"))
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), ZyxelNoRedirect(), urllib.request.HTTPSHandler(context=context))
    data = None if body is None else json.dumps(body).encode()
    headers = {
        "X-ZyxelNebula-API-Key": profile["api_key"],
        "Accept": "application/json",
        "Content-Type": "application/json",
    }
    req = urllib.request.Request(spec["endpoint"] + path, data=data, headers=headers, method=verb)
    with opener.open(req, timeout=12) as response:
        if response.status != 200:
            raise ValueError("Nebula response unavailable")
        raw = response.read(2097153)
    if len(raw) > 2097152:
        raise ValueError("Nebula response limit")
    return json.loads(raw)


def zyxel_wifi_collect_site(spec, profile, reader=zyxel_wifi_request):
    caps = zyxel_discover_capabilities(spec["reads"])
    access_points = []
    clients = []
    limitations = list(caps["limitations"])
    if "online-status" in spec["reads"]:
        try:
            status = reader(spec, profile, f"/v1/nebula/{spec['site_id']}/online-status?type=AP")
            if isinstance(status, list):
                for item in status[:64]:
                    if not isinstance(item, dict):
                        continue
                    access_points.append({
                        "dev_id": item.get("devId") if isinstance(item.get("devId"), str) else None,
                        "status": item.get("currentStatus") if isinstance(item.get("currentStatus"), str) else "unknown",
                    })
        except Exception:
            limitations.append("online-status_unavailable")
    if "ap-clients" in spec["reads"]:
        try:
            # Official V1 attribute list only; do not call private features.
            payload = reader(
                spec, profile, f"/v1/nebula/{spec['site_id']}/ap-clients",
                body=["mac_address", "ipv4", "last_seen", "connected_device_id", "first_seen", "ssid", "wifi_sta"],
                method="POST",
            )
            rows = payload if isinstance(payload, list) else []
            for item in rows[:256]:
                if not isinstance(item, dict):
                    continue
                wifi = item.get("wifiStation") if isinstance(item.get("wifiStation"), dict) else {}
                clients.append({
                    "mac": item.get("macAddress") if isinstance(item.get("macAddress"), str) else None,
                    "ip": item.get("ipv4Address") if isinstance(item.get("ipv4Address"), str) else None,
                    "ap_id": item.get("connectedTo") if isinstance(item.get("connectedTo"), str) else None,
                    "ssid": (item.get("ssid") or {}).get("name") if isinstance(item.get("ssid"), dict) else None,
                    "rssi": wifi.get("signal") if type(wifi.get("signal")) in (int, float) else None,
                    "band": wifi.get("band") if isinstance(wifi.get("band"), str) else None,
                    "channel": wifi.get("channel") if type(wifi.get("channel")) is int else None,
                    "status": wifi.get("status") if isinstance(wifi.get("status"), str) else None,
                    "first_seen": item.get("firstSeen") if type(item.get("firstSeen")) in (int, float) else None,
                    "last_seen": item.get("lastSeen") if type(item.get("lastSeen")) in (int, float) else None,
                })
        except Exception:
            limitations.append("ap-clients_unavailable")
    site_clients = []
    if "site-clients" in spec["reads"]:
        try:
            payload = reader(
                spec, profile, f"/v1/nebula/{spec['site_id']}/site-clients",
                body=["mac_address", "ipv4", "last_seen", "connected_device_id", "ssid"],
                method="POST",
            )
            rows = payload if isinstance(payload, list) else []
            for item in rows[:256]:
                if not isinstance(item, dict):
                    continue
                site_clients.append({
                    "mac": item.get("macAddress") if isinstance(item.get("macAddress"), str) else None,
                    "ip": item.get("ipv4Address") if isinstance(item.get("ipv4Address"), str) else None,
                    "ap_id": item.get("connectedTo") if isinstance(item.get("connectedTo"), str) else None,
                    "ssid": (item.get("ssid") or {}).get("name") if isinstance(item.get("ssid"), dict) else None,
                    "last_seen": item.get("lastSeen") if type(item.get("lastSeen")) in (int, float) else None,
                })
        except Exception:
            limitations.append("site-clients_unavailable")
    wlan_settings = []
    if "wlan-settings" in spec["reads"]:
        try:
            payload = reader(spec, profile, f"/v1/nebula/{spec['site_id']}/wlan-settings")
            rows = payload if isinstance(payload, list) else ([payload] if isinstance(payload, dict) else [])
            for item in rows[:64]:
                if not isinstance(item, dict):
                    continue
                ssid = item.get("ssid") or item.get("name")
                wlan_settings.append({
                    "ssid": ssid if isinstance(ssid, str) else None,
                    "enabled": item.get("enabled") if item.get("enabled") in (True, False) else None,
                    "band": item.get("band") if isinstance(item.get("band"), str) else None,
                    "vlan": item.get("vlan") if type(item.get("vlan")) is int else None,
                })
        except Exception:
            limitations.append("wlan-settings_unavailable")
    detections = _detect_wifi_issues(access_points, clients or site_clients)
    bindings = []
    for ap in access_points:
        ap_id = ap.get("dev_id")
        if ap_id and ap_id in spec.get("switch_bindings", {}):
            bind = spec["switch_bindings"][ap_id]
            if isinstance(bind, dict) and isinstance(bind.get("switch"), str) and isinstance(bind.get("port"), str):
                bindings.append({"ap_id": ap_id, "switch": bind["switch"], "port": bind["port"], "basis": "administrator_enrolled"})
    # AUD-018: collection success and verified AP identity — freshness alone is insufficient.
    status_read_ok = "online-status" not in spec["reads"] or "online-status_unavailable" not in limitations
    clients_read_ok = "ap-clients" not in spec["reads"] or "ap-clients_unavailable" not in limitations
    site_clients_ok = "site-clients" not in spec["reads"] or "site-clients_unavailable" not in limitations
    wlan_ok = "wlan-settings" not in spec["reads"] or "wlan-settings_unavailable" not in limitations
    collection_ok = status_read_ok and clients_read_ok and site_clients_ok and wlan_ok and "api_unavailable" not in limitations
    ap_identity_verified = bool(access_points) and all(
        isinstance(ap.get("dev_id"), str) and ap["dev_id"] for ap in access_points
    )
    required_bindings = set(spec.get("switch_bindings", {}))
    bound_ids = {b["ap_id"] for b in bindings}
    switch_port_binding_verified = required_bindings <= bound_ids if required_bindings else True
    unknown_ap = any(d.get("kind") == "access_point_status_unknown" for d in detections)
    return {
        "device": spec["device"],
        "site_id": spec["site_id"],
        "capabilities": caps,
        "access_points": access_points,
        "clients": clients,
        "site_clients": site_clients,
        "wlan_settings": wlan_settings,
        "detections": detections,
        "switch_port_bindings": bindings,
        "limitations": limitations,
        "collection_ok": collection_ok,
        "ap_identity_verified": ap_identity_verified,
        "switch_port_binding_verified": switch_port_binding_verified,
        "topology_conflict": False,
        "unknown_ap_status": unknown_ap,
        "authority": "none",
        "automatic_repair": False,
        "poe_cycle_authorized": False,
    }


_AP_ONLINE = frozenset(("ONLINE", "online", "Online"))
_AP_OFFLINE = frozenset(("OFFLINE", "offline", "Offline", "DOWN", "down"))


def _detect_wifi_issues(access_points, clients):
    """BUG-204/205: distinguish unknown vs offline; client density is not RF congestion."""
    detections = []
    for ap in access_points:
        status = ap.get("status")
        if not isinstance(status, str) or not status.strip():
            detections.append({"kind": "access_point_status_unknown", "ap_id": ap.get("dev_id"), "evidence": status})
            continue
        if status in _AP_OFFLINE or status.upper() == "OFFLINE":
            detections.append({"kind": "access_point_outage", "ap_id": ap.get("dev_id"), "evidence": status})
        elif status not in _AP_ONLINE and status.upper() != "ONLINE":
            detections.append({"kind": "access_point_status_unknown", "ap_id": ap.get("dev_id"), "evidence": status})
    weak = [c for c in clients if type(c.get("rssi")) in (int, float) and c["rssi"] <= -80]
    if weak:
        detections.append({"kind": "weak_coverage", "count": len(weak), "sample_macs": [c.get("mac") for c in weak[:5]]})
    channels = {}
    for c in clients:
        if type(c.get("channel")) is int and isinstance(c.get("band"), str):
            key = (c["band"], c["channel"])
            channels[key] = channels.get(key, 0) + 1
    dense = [({"band": b, "channel": ch, "clients": n}) for (b, ch), n in channels.items() if n >= 12]
    if dense:
        # Client count alone is density, not measured RF congestion.
        detections.append({"kind": "high_client_density", "channels": dense[:8]})
    for c in clients:
        util = c.get("airtime_utilization") if c.get("airtime_utilization") is not None else c.get("utilization")
        retries = c.get("retry_rate")
        if type(util) in (int, float) and util >= 0.7 and type(retries) in (int, float) and retries >= 0.2:
            detections.append({
                "kind": "rf_congestion",
                "band": c.get("band"),
                "channel": c.get("channel"),
                "utilization": util,
                "retry_rate": retries,
            })
            break
    return detections


def zyxel_wifi_collect(database, entries, integration_enrollment, service, reader=zyxel_wifi_request, now=None):
    now = time.time() if now is None else now
    specs = zyxel_wifi_enrollment(entries, integration_enrollment)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS zyxel_wifi_latest (device TEXT PRIMARY KEY, observed REAL, result TEXT)")
    active = set()
    for spec in specs:
        active.add(spec["device"])
        try:
            profile = service.resolve_for_adapter("zyxel_nebula", spec["device"])
            result = zyxel_wifi_collect_site(spec, profile, reader=reader)
        except Exception:
            result = {
                "device": spec["device"],
                "site_id": spec["site_id"],
                "capabilities": zyxel_discover_capabilities(spec["reads"]),
                "access_points": [],
                "clients": [],
                "detections": [],
                "switch_port_bindings": [],
                "limitations": ["api_unavailable"],
                "collection_ok": False,
                "ap_identity_verified": False,
                "switch_port_binding_verified": False,
                "topology_conflict": False,
                "unknown_ap_status": True,
                "authority": "none",
                "automatic_repair": False,
                "poe_cycle_authorized": False,
            }
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute("SELECT observed FROM zyxel_wifi_latest WHERE device=?", (spec["device"],)).fetchone()
            if prior and prior[0] >= now:
                continue
            db.execute("INSERT OR REPLACE INTO zyxel_wifi_latest VALUES (?,?,?)", (spec["device"], now, json.dumps(result)))
    with closing(sqlite3.connect(database)) as db, db:
        for (device,) in db.execute("SELECT device FROM zyxel_wifi_latest").fetchall():
            if device not in active:
                db.execute("DELETE FROM zyxel_wifi_latest WHERE device=? AND observed<=?", (device, now))


def zyxel_wifi_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='zyxel_wifi_latest'").fetchone():
            return {"sites": [], "authority": "none"}
        rows = db.execute("SELECT device,observed,result FROM zyxel_wifi_latest ORDER BY device LIMIT 8").fetchall()
    sites = []
    for device, stamp, raw in rows:
        value = json.loads(raw)
        # BUG-206: stale snapshots are historical only — clear actionable detections/bindings.
        if not -5 <= now - stamp <= 900:
            value = {
                **value,
                "detections": [],
                "switch_port_bindings": [],
                "clients": [],
                "actionable": False,
                "freshness": "stale",
                "historical_only": True,
            }
            value.setdefault("limitations", [])
            if "stale_snapshot" not in value["limitations"]:
                value["limitations"] = list(value["limitations"]) + ["stale_snapshot"]
        else:
            # AUD-018: fresh alone never authorizes PoE or repair decisions.
            collection_ok = value.get("collection_ok") is True
            identity_ok = value.get("ap_identity_verified") is True
            binding_ok = value.get("switch_port_binding_verified") is True
            no_conflict = value.get("topology_conflict") is not True
            unknown_ap = value.get("unknown_ap_status") is True or any(
                isinstance(d, dict) and d.get("kind") == "access_point_status_unknown"
                for d in (value.get("detections") or [])
            )
            site_ok = isinstance(value.get("site_id"), str) and bool(value.get("site_id"))
            value["actionable"] = collection_ok and identity_ok and binding_ok and no_conflict and site_ok and not unknown_ap
            value["freshness"] = "fresh"
            value["historical_only"] = False
            value["poe_cycle_authorized"] = False
        sites.append({"device": device, "observed": stamp, **value})
    return {"sites": sites, "authority": "none", "automatic_repair": False, "poe_cycle_authorized": False}


def zyxel_wifi_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_ZYXEL_WIFI_ENABLED") == "1":
                service, _ = integration_context()
                zyxel_wifi_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_ZYXEL_WIFI_ENROLLMENT", "[]")),
                    json.loads(os.environ.get("INFRAOPS_INTEGRATION_ENROLLMENT", "[]")),
                    service,
                )
        except Exception as exc:
            log_worker_failure('zyxel_wi_fi', exc)
        time.sleep(180)
