"""F74: evidence-backed end-to-end connectivity investigation. No generic advice filler."""
import json
import re
import sqlite3
import time
from contextlib import closing

PATH_STAGES = (
    "client",
    "wireless_or_access",
    "switch",
    "core_router",
    "dns",
    "wan",
    "external",
)


def connectivity_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 64:
        raise ValueError("Invalid connectivity enrollment")
    result = {}
    for entry in entries:
        if not isinstance(entry, dict) or set(entry) != {"instance", "client_ip", "expected_dns", "expected_wan"}:
            raise ValueError("Invalid connectivity target")
        instance, ip, dns, wan = (entry[k] for k in ("instance", "client_ip", "expected_dns", "expected_wan"))
        if not isinstance(instance, str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}", instance) or instance in result:
            raise ValueError("Invalid instance")
        if not isinstance(ip, str) or not re.fullmatch(r"(?:\d{1,3}\.){3}\d{1,3}", ip):
            raise ValueError("Invalid client IP")
        if not isinstance(dns, str) or dns not in ("dns1", "dns2", "either"):
            raise ValueError("Invalid expected DNS")
        if not isinstance(wan, str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,64}", wan):
            raise ValueError("Invalid expected WAN")
        result[instance] = dict(entry)
    return result


def _stage(name, status, evidence, hypothesis=None):
    return {
        "stage": name,
        "status": status,
        "evidence": evidence if isinstance(evidence, dict) else {},
        "hypothesis": hypothesis,
    }


def investigate_path(spec, evidence_pack):
    """Correlate enrolled evidence into a single investigation result."""
    if not isinstance(evidence_pack, dict):
        raise ValueError("Invalid evidence pack")
    stages = []
    client = evidence_pack.get("client") if isinstance(evidence_pack.get("client"), dict) else {}
    wifi = evidence_pack.get("wifi") if isinstance(evidence_pack.get("wifi"), dict) else {}
    access = evidence_pack.get("access_port") if isinstance(evidence_pack.get("access_port"), dict) else {}
    switch = evidence_pack.get("switch") if isinstance(evidence_pack.get("switch"), dict) else {}
    core = evidence_pack.get("core_router") if isinstance(evidence_pack.get("core_router"), dict) else {}
    dns = evidence_pack.get("dns") if isinstance(evidence_pack.get("dns"), dict) else {}
    wan = evidence_pack.get("wan") if isinstance(evidence_pack.get("wan"), dict) else {}
    external = evidence_pack.get("external") if isinstance(evidence_pack.get("external"), dict) else {}

    if client.get("reachable") is True:
        stages.append(_stage("client", "ok", {"ip": spec["client_ip"], "mac": client.get("mac")}))
    elif client.get("reachable") is False:
        stages.append(_stage("client", "failed", {"ip": spec["client_ip"]}, "client_offline_or_wrong_ip"))
    else:
        stages.append(_stage("client", "unknown", {"ip": spec["client_ip"]}))

    if wifi:
        rssi = wifi.get("rssi")
        if wifi.get("ap_status") and str(wifi.get("ap_status")).upper() != "ONLINE":
            stages.append(_stage("wireless_or_access", "failed", wifi, "access_point_outage"))
        elif type(rssi) in (int, float) and rssi <= -80:
            stages.append(_stage("wireless_or_access", "degraded", wifi, "wireless_signal_weak"))
        elif wifi.get("congested") is True:
            stages.append(_stage("wireless_or_access", "degraded", wifi, "wireless_congestion"))
        elif wifi.get("associated") is True:
            stages.append(_stage("wireless_or_access", "ok", wifi))
        else:
            stages.append(_stage("wireless_or_access", "unknown", wifi))
    elif access:
        if access.get("running") is False:
            stages.append(_stage("wireless_or_access", "failed", access, "access_port_down"))
        elif access.get("running") is True:
            stages.append(_stage("wireless_or_access", "ok", {
                **access,
                "note": "FDB/port evidence is not sole proof of physical attachment",
            }))
        else:
            stages.append(_stage("wireless_or_access", "unknown", access))
    else:
        stages.append(_stage("wireless_or_access", "unknown", {}))

    if switch.get("uplink_running") is False:
        stages.append(_stage("switch", "failed", switch, "switch_uplink_problem"))
    elif switch.get("crc_errors"):
        stages.append(_stage("switch", "degraded", switch, "switch_link_errors"))
    elif switch.get("uplink_running") is True:
        stages.append(_stage("switch", "ok", switch))
    else:
        stages.append(_stage("switch", "unknown", switch))

    if core.get("cpu_saturated") is True or core.get("queue_congested") is True:
        stages.append(_stage("core_router", "degraded", core, "router_congestion"))
    elif core.get("reachable") is True:
        stages.append(_stage("core_router", "ok", core))
    elif core.get("reachable") is False:
        stages.append(_stage("core_router", "failed", core, "core_unreachable"))
    else:
        stages.append(_stage("core_router", "unknown", core))

    dns_ok = dns.get("success")
    dns_server = dns.get("server")
    if dns_ok is True and (spec["expected_dns"] == "either" or dns_server == spec["expected_dns"]):
        stages.append(_stage("dns", "ok", dns))
    elif dns_ok is False:
        stages.append(_stage("dns", "failed", dns, "dns_failure"))
    else:
        stages.append(_stage("dns", "unknown", dns))

    wan_status = wan.get("status")
    if wan_status == "healthy":
        stages.append(_stage("wan", "ok", wan))
    elif wan_status in ("path_unreachable", "partial_connectivity"):
        stages.append(_stage("wan", "failed", wan, "wan_degradation"))
    elif wan_status == "dns_failure_suspected":
        stages.append(_stage("wan", "degraded", wan, "wan_dns_suspected"))
    else:
        stages.append(_stage("wan", "unknown", wan))

    if external.get("reachable") is True:
        stages.append(_stage("external", "ok", external))
    elif external.get("reachable") is False and wan_status == "healthy" and dns_ok is True:
        stages.append(_stage("external", "failed", external, "external_service_failure"))
    elif external.get("reachable") is False:
        stages.append(_stage("external", "failed", external, "external_or_upstream_path"))
    else:
        stages.append(_stage("external", "unknown", external))

    primary = next((s for s in stages if s["status"] in ("failed", "degraded") and s.get("hypothesis")), None)
    explanation = None
    if primary:
        explanation = {
            "summary": primary["hypothesis"],
            "stage": primary["stage"],
            "status": primary["status"],
            "evidence": primary["evidence"],
        }
    elif all(s["status"] == "ok" for s in stages):
        explanation = {"summary": "path_appears_healthy", "stage": "external", "status": "ok", "evidence": {}}
    else:
        explanation = {"summary": "insufficient_evidence", "stage": "unknown", "status": "unknown", "evidence": {}}

    return {
        "instance": spec["instance"],
        "client_ip": spec["client_ip"],
        "path": "Client → Zyxel AP or MikroTik access port → Switch → CCR2004 → Starlink/Teltonika → Internet (+ DNS1/DNS2)",
        "stages": stages,
        "explanation": explanation,
        "authority": "none",
        "generic_advice": False,
    }


def connectivity_investigate(database, enrollment, evidence_by_instance, now=None):
    now = time.time() if now is None else now
    specs = connectivity_enrollment(enrollment)
    if not isinstance(evidence_by_instance, dict):
        raise ValueError("Invalid evidence map")
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS connectivity_investigations (instance TEXT PRIMARY KEY, observed REAL, result TEXT)")
    results = []
    for instance, spec in specs.items():
        pack = evidence_by_instance.get(instance) or {}
        result = investigate_path(spec, pack)
        results.append(result)
        with closing(sqlite3.connect(database)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            prior = db.execute("SELECT observed FROM connectivity_investigations WHERE instance=?", (instance,)).fetchone()
            if prior and prior[0] >= now:
                continue
            db.execute("INSERT OR REPLACE INTO connectivity_investigations VALUES (?,?,?)", (instance, now, json.dumps(result)))
    return results


def connectivity_snapshot(database, instance=None, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='connectivity_investigations'").fetchone():
            return {"investigations": [], "authority": "none"}
        if instance:
            rows = db.execute(
                "SELECT instance,observed,result FROM connectivity_investigations WHERE instance=? LIMIT 1",
                (instance,),
            ).fetchall()
        else:
            rows = db.execute(
                "SELECT instance,observed,result FROM connectivity_investigations ORDER BY observed DESC LIMIT 64"
            ).fetchall()
    out = []
    for ident, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 900:
            value["status"] = "stale"
        value["authority"] = "none"
        value["generic_advice"] = False
        out.append({"instance": ident, "observed": stamp, **value})
    return {"investigations": out, "authority": "none"}


def connectivity_one_click(database, instance, enrollment, evidence_pack, now=None):
    """Dashboard one-click investigation for a single enrolled instance."""
    specs = connectivity_enrollment(enrollment)
    if instance not in specs:
        raise ValueError("Instance not enrolled for connectivity investigation")
    connectivity_investigate(database, [specs[instance]], {instance: evidence_pack}, now=now)
    return connectivity_snapshot(database, instance=instance, now=now)
