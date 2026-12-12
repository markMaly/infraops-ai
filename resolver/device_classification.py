"""F69: classify network hosts from enrolled evidence without privileged auto-enrollment."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json
import json
import re
import sqlite3
import time
from contextlib import closing

DEVICE_CLASSES = frozenset((
    "network_infrastructure", "server", "raspberry_pi", "nas", "computer",
    "apple_device", "mobile", "iot", "camera", "media", "smart_home_controller",
    "guest", "unknown",
))

# Public OUI prefixes (normalized uppercase, no separators). Advisory only.
OUI_HINTS = {
    "DC2C6E": ("network_infrastructure", "MikroTik"),
    "48A98A": ("network_infrastructure", "MikroTik"),
    "2C:C8:1B".replace(":", ""): ("network_infrastructure", "MikroTik"),
    "B0:4E:26".replace(":", ""): ("network_infrastructure", "Zyxel"),
    "B8:EC:A3".replace(":", ""): ("network_infrastructure", "Zyxel"),
    "DC:EF:CA".replace(":", ""): ("nas", "QNAP"),
    "24:5E:BE".replace(":", ""): ("nas", "QNAP"),
    "B8:27:EB".replace(":", ""): ("raspberry_pi", "Raspberry Pi"),
    "DC:A6:32".replace(":", ""): ("raspberry_pi", "Raspberry Pi"),
    "E4:5F:01".replace(":", ""): ("raspberry_pi", "Raspberry Pi"),
    "28:6A:BA".replace(":", ""): ("apple_device", "Apple"),
    "F0:18:98".replace(":", ""): ("apple_device", "Apple"),
    "A4:83:E7".replace(":", ""): ("apple_device", "Apple"),
    "3C:22:FB".replace(":", ""): ("apple_device", "Apple"),
    "00:04:4B".replace(":", ""): ("media", "NVIDIA/Shield"),
    "00:18:DD".replace(":", ""): ("media", "HDHomeRun"),
    "00:0D:B9".replace(":", ""): ("smart_home_controller", "Fibaro"),
    "70:EE:50".replace(":", ""): ("iot", "Netatmo"),
    "00:17:88".replace(":", ""): ("iot", "Philips Hue"),
    "54:AF:97".replace(":", ""): ("iot", "Nuki"),
    "B0:95:75".replace(":", ""): ("iot", "Tapo"),
    "B0:4A:39".replace(":", ""): ("iot", "Roborock"),
    "00:1A:79".replace(":", ""): ("network_infrastructure", "Teltonika"),
}

HOSTNAME_HINTS = (
    (re.compile(r"(?i)\b(crs|ccr|mikrotik|router|switch|nwa|ap-|access[-_]?point)\b"), "network_infrastructure", 0.85),
    (re.compile(r"(?i)\b(dns|technitium|pi-|raspberry|rpi)\b"), "raspberry_pi", 0.8),
    (re.compile(r"(?i)\b(qnap|nas|ts-)\b"), "nas", 0.85),
    (re.compile(r"(?i)\b(nuc|ubuntu|server|grafana|prometheus)\b"), "server", 0.75),
    (re.compile(r"(?i)\b(iphone|ipad|macbook|imac|homepod|apple[-_]?tv)\b"), "apple_device", 0.8),
    (re.compile(r"(?i)\b(android|pixel|galaxy|phone)\b"), "mobile", 0.7),
    (re.compile(r"(?i)\b(camera|cam-|netatmo[-_]?cam|tapo[-_]?c)\b"), "camera", 0.8),
    (re.compile(r"(?i)\b(plex|hdhomerun|appletv|shield)\b"), "media", 0.8),
    (re.compile(r"(?i)\b(hc3|fibaro|hue|nuki|roborock|homebridge)\b"), "smart_home_controller", 0.8),
    (re.compile(r"(?i)\bguest\b"), "guest", 0.7),
)

MAC_RE = re.compile(r"^[0-9A-Fa-f]{2}([:\-]?[0-9A-Fa-f]{2}){5}$")
LOCAL_ADMIN_BIT = 0x02


def normalize_mac(value):
    if not isinstance(value, str) or not MAC_RE.fullmatch(value.strip()):
        raise ValueError("Invalid MAC")
    hexed = re.sub(r"[:\-]", "", value.strip()).upper()
    if len(hexed) != 12:
        raise ValueError("Invalid MAC length")
    return ":".join(hexed[i:i + 2] for i in range(0, 12, 2))


def mac_is_randomized(mac):
    """IEEE locally administered bit often indicates OS randomized MAC."""
    first = int(normalize_mac(mac).split(":")[0], 16)
    return bool(first & LOCAL_ADMIN_BIT)


def device_classification_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 64:
        raise ValueError("Invalid classification enrollment")
    result = {}
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"device", "mac", "class"}:
            raise ValueError("Invalid classification enrollment entry")
        device, mac, cls = entry["device"], entry["mac"], entry["class"]
        if not isinstance(device, str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}", device):
            raise ValueError("Invalid enrolled device identity")
        if cls not in DEVICE_CLASSES or cls == "unknown":
            raise ValueError("Invalid enrolled class")
        mac = normalize_mac(mac)
        if mac in result:
            raise ValueError("Duplicate enrolled MAC")
        result[mac] = {"device": device, "class": cls, "confidence": 1.0, "basis": "authenticated_inventory"}
    return result


def classify_evidence(row, enrolled=None):
    """Classify one observational row. Never grants enrollment or write authority."""
    enrolled = enrolled or {}
    mac = normalize_mac(row["mac"]) if isinstance(row.get("mac"), str) and MAC_RE.fullmatch(str(row.get("mac", "")).strip()) else None
    if mac is None:
        return {"class": "unknown", "confidence": 0.0, "basis": "missing_mac", "authority": "none", "auto_enroll": False}
    randomized = mac_is_randomized(mac)
    identity_key = mac if not randomized else "rand:" + mac
    if mac in enrolled:
        hit = enrolled[mac]
        return {
            "identity_key": identity_key,
            "mac": mac,
            "randomized_mac": randomized,
            "class": hit["class"],
            "confidence": 1.0,
            "basis": hit["basis"],
            "enrolled_device": hit["device"],
            "vendor_hint": None,
            "authority": "none",
            "auto_enroll": False,
        }
    oui = mac.replace(":", "")[:6]
    vendor_class, vendor = OUI_HINTS.get(oui, (None, None))
    hostname = row.get("hostname") if isinstance(row.get("hostname"), str) else ""
    host_class, host_conf = None, 0.0
    for pattern, cls, conf in HOSTNAME_HINTS:
        if pattern.search(hostname):
            host_class, host_conf = cls, conf
            break
    evidence_bits = []
    if vendor_class:
        evidence_bits.append(("oui", vendor_class, 0.55 if not randomized else 0.2))
    if host_class:
        evidence_bits.append(("hostname", host_class, host_conf if not randomized else min(host_conf, 0.45)))
    source = row.get("source")
    if source in ("lldp", "cdp") and row.get("peer_role") == "network":
        evidence_bits.append(("neighbor", "network_infrastructure", 0.9))
    if not evidence_bits:
        return {
            "identity_key": identity_key,
            "mac": mac,
            "randomized_mac": randomized,
            "class": "unknown",
            "confidence": 0.0,
            "basis": "insufficient_evidence",
            "vendor_hint": vendor,
            "authority": "none",
            "auto_enroll": False,
        }
    # Prefer highest confidence; require agreement when multiple sources disagree.
    evidence_bits.sort(key=lambda x: x[2], reverse=True)
    top = evidence_bits[0]
    if len(evidence_bits) > 1 and evidence_bits[1][1] != top[1] and evidence_bits[1][2] >= 0.5:
        cls, conf, basis = "unknown", min(top[2], 0.4), "conflicting_evidence"
    else:
        cls, conf, basis = top[1], top[2], top[0]
    if randomized and cls not in ("guest", "mobile", "apple_device", "unknown"):
        conf = min(conf, 0.5)
    return {
        "identity_key": identity_key,
        "mac": mac,
        "randomized_mac": randomized,
        "class": cls if cls in DEVICE_CLASSES else "unknown",
        "confidence": round(float(conf), 3),
        "basis": basis,
        "vendor_hint": vendor,
        "ip": row.get("ip") if isinstance(row.get("ip"), str) else None,
        "switch": row.get("switch") if isinstance(row.get("switch"), str) else None,
        "port": row.get("port") if isinstance(row.get("port"), str) else None,
        "hostname": hostname or None,
        "authority": "none",
        "auto_enroll": False,
    }


def device_classification_collect(database, observations, enrollment=None, now=None):
    if observations is None:
        return {
            "status": "unavailable",
            "reason": "live_collector_not_configured",
            "authority": "none",
            "fabricated": False,
        }
    now = time.time() if now is None else now
    enrolled = device_classification_enrollment(enrollment or [])
    if not isinstance(observations, list) or len(observations) > 5000:
        raise ValueError("Invalid observation batch")
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(
            "CREATE TABLE IF NOT EXISTS device_classification ("
            "identity_key TEXT PRIMARY KEY, mac TEXT, randomized INTEGER, class TEXT, confidence REAL, "
            "basis TEXT, vendor_hint TEXT, ip TEXT, switch TEXT, port TEXT, hostname TEXT, "
            "first_seen REAL, last_seen REAL, ip_history TEXT, port_history TEXT, result TEXT)"
        )
    for row in observations:
        if not isinstance(row, dict):
            continue
        try:
            result = classify_evidence(row, enrolled)
        except ValueError:
            continue
        key = result["identity_key"]
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute(
                "SELECT first_seen,last_seen,ip_history,port_history,result FROM device_classification WHERE identity_key=?",
                (key,),
            ).fetchone()
            if prior and prior[1] >= now:
                continue
            first = prior[0] if prior else now
            ip_hist = json.loads(prior[2]) if prior else []
            port_hist = json.loads(prior[3]) if prior else []
            ip = result.get("ip")
            if ip and (not ip_hist or ip_hist[-1].get("ip") != ip):
                ip_hist.append({"ip": ip, "observed": now})
            port = None
            if result.get("switch") and result.get("port"):
                port = {"switch": result["switch"], "port": result["port"], "observed": now}
                if not port_hist or port_hist[-1].get("switch") != port["switch"] or port_hist[-1].get("port") != port["port"]:
                    port_hist.append(port)
            ip_hist, port_hist = ip_hist[-20:], port_hist[-20:]
            payload = {**result, "first_seen": first, "last_seen": now, "ip_history": ip_hist, "port_history": port_hist}
            db.execute(
                "INSERT OR REPLACE INTO device_classification VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    key, result.get("mac"), 1 if result.get("randomized_mac") else 0, result["class"],
                    result["confidence"], result["basis"], result.get("vendor_hint"), result.get("ip"),
                    result.get("switch"), result.get("port"), result.get("hostname"), first, now,
                    json.dumps(ip_hist), json.dumps(port_hist), json.dumps(payload),
                ),
            )


def device_classification_snapshot(database, now=None, limit=200):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='device_classification'").fetchone():
            return {"devices": [], "authority": "none", "auto_enroll": False}
        rows = db.execute(
            "SELECT result,last_seen FROM device_classification ORDER BY last_seen DESC LIMIT ?",
            (max(1, min(int(limit), 500)),),
        ).fetchall()
    devices = []
    for raw, stamp in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 86400:
            value["status"] = "stale"
        value["auto_enroll"] = False
        value["authority"] = "none"
        devices.append(value)
    return {"devices": devices, "authority": "none", "auto_enroll": False}


def device_classification_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_DEVICE_CLASSIFICATION_ENABLED") == "1":
                # Observations are supplied by enrolled collectors; empty batch keeps table stable.
                observations = live_payload_or_skip("INFRAOPS_DEVICE_CLASSIFICATION_TEST_INJECT", "INFRAOPS_DEVICE_CLASSIFICATION_OBSERVATIONS", "[]")
                enrollment = json.loads(os.environ.get("INFRAOPS_DEVICE_CLASSIFICATION_ENROLLMENT", "[]"))
                device_classification_collect(DB, observations, enrollment)
        except Exception as exc:
            log_worker_failure('device_classification', exc)
        time.sleep(120)
