"""Agent-side binding and independent verification of accepted maintenance helpers."""
import re
import math
import hashlib

MAINTENANCE_ALERTS={"plex":"InfraOps NAS service unhealthy","certificate":"InfraOps certificate expiring","fibaro":"InfraOps Fibaro Quick App unhealthy","wan":"InfraOps WAN connectivity degraded"}

def maintenance_recovery_enrollment(entries):
    if not isinstance(entries,list) or len(entries)>20:
        raise ValueError("Invalid maintenance enrollment")
    result={}
    seen=set()
    for e in entries:
        if not isinstance(e,dict) or set(e)!={"instance","kind","device","resource","probe","expected_enabled"} or e["expected_enabled"] is not True:
            raise ValueError("Invalid maintenance binding")
        if not isinstance(e["kind"],str) or e["kind"] not in MAINTENANCE_ALERTS or not all(isinstance(e[k],str) and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,64}",e[k]) for k in ("instance","device","resource","probe")) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",e["device"]):
            raise ValueError("Invalid maintenance identity")
        key=(e["kind"],e["instance"])
        if key in result or (e["device"],e["kind"]) in seen:
            raise ValueError("Duplicate helper binding")
        seen.add((e["device"],e["kind"]))
        result[key]=dict(e)
    return result

def match_maintenance_recovery(labels,bindings):
    if not isinstance(labels,dict) or not isinstance(labels.get("instance"),str):
        return None
    for kind,alert in MAINTENANCE_ALERTS.items():
        if labels.get("alertname")!=alert:
            continue
        target=bindings.get((kind,labels["instance"]))
        if target and labels.get({"plex":"service","certificate":"certificate_id","fibaro":"quick_app_id","wan":"controller_profile"}[kind])==target["resource"]:
            return target
    return None

def maintenance_target_key(target):
    return hashlib.sha256((target["kind"]+":"+target["device"]+":"+target["resource"]).encode()).hexdigest()

def maintenance_recovery_observe(target,diagnosis,probe,after,now):
    base={"status":"unknown"}
    stamp=probe.get("sample_time")
    if type(stamp) not in (int,float) or not math.isfinite(stamp) or stamp<=after or not -5<=now-stamp<=120:
        return base
    kind=target["kind"]
    good,bad={
        "plex":("service_healthy","service_recovery_review_candidate"),
        "certificate":("healthy","expiring"),
        "fibaro":("functional_health_observed","quick_app_failure_review_candidate"),
        "wan":("backup_route_and_client_health_observed","disabled_controller_review_candidate"),
    }[kind]
    if diagnosis.get("status")==good and probe.get("status")=="healthy":
        return {"status":"healthy","sample_time":stamp}
    if diagnosis.get("status")==bad and probe.get("status")==("healthy" if kind=="certificate" else "unhealthy"):
        return {"status":"repair_candidate"}
    return base
