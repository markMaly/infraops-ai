"""Storage-aware NAS/Plex incident diagnosis. No QNAP commands or write authority."""
import re
import math

def nas_recovery_enrollment(entries):
    if not isinstance(entries,list) or len(entries)>8:
        raise ValueError("Invalid NAS recovery enrollment")
    result={}
    pairs=set()
    probes=set()
    valid=lambda v:isinstance(v,str) and bool(re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",v))
    for e in entries:
        if not isinstance(e,dict) or set(e)!={"instance","device","service","service_probe","management_probe","pools","disks"}:
            raise ValueError("Invalid NAS recovery target")
        if not all(valid(e[k]) for k in ("instance","device","service","service_probe","management_probe")) or e["service"]!="plex" or e["instance"] in result or (e["device"],e["service"]) in pairs or e["service_probe"]==e["management_probe"] or e["service_probe"] in probes or e["management_probe"] in probes:
            raise ValueError("Invalid NAS recovery identity")
        for key in ("pools","disks"):
            if not isinstance(e[key],list) or not 1<=len(e[key])<=16 or not all(valid(v) for v in e[key]) or len(set(e[key]))!=len(e[key]):
                raise ValueError("Incomplete or duplicate storage inventory")
        pairs.add((e["device"],e["service"]))
        probes.update((e["service_probe"],e["management_probe"]))
        result[e["instance"]]=dict(e)
    return result

def nas_required_resources(target):
    return {(kind,p) for p in target["pools"] for kind in ("pool_healthy","pool_used_percent")} | {("disk_healthy",d) for d in target["disks"]} | {("service_healthy",target["service"])}

def nas_recovery_diagnose(target,snapshot,management,service,now):
    base={"device":target["device"],"service":target["service"],"authority":"none","automatic_write":False,"status":"unknown","recommendation":"collect_evidence"}
    rows={}
    duplicates=set()
    for r in snapshot.get("resources",[]):
        if not isinstance(r,dict) or r.get("device")!=target["device"]:
            continue
        key=(r.get("kind"),r.get("resource"))
        if key in rows:
            duplicates.add(key)
        rows[key]=r
    required=nas_required_resources(target)
    def fresh(row):
        t=row.get("sample_time")
        return type(t) in (float,int) and math.isfinite(t) and -5<=now-t<=300
    storage=required-{("service_healthy",target["service"])}
    warnings=[]
    unknown=[]
    for k in sorted(storage):
        r=rows.get(k,{})
        if k in duplicates or not fresh(r):
            unknown.append(k)
        elif r.get("status") in ("health_warning","capacity_warning"):
            warnings.append(k)
        elif r.get("status")!="observed_normal":
            unknown.append(k)
    # Any additional enrolled storage warning also vetoes a restart recommendation.
    for k,r in rows.items():
        if k[0] in ("pool_healthy","pool_used_percent","disk_healthy") and k not in storage:
            if fresh(r) and r.get("status") in ("health_warning","capacity_warning"):
                warnings.append(k)
            else:
                unknown.append(k)
    result={**base,"storage_warning_count":len(warnings),"storage_unknown_count":len(unknown),"storage_expected_count":len(storage)}
    if warnings:
        return {**result,"status":"storage_warning","recommendation":"protect_data_and_review_storage"}
    if unknown:
        return {**result,"status":"storage_unverified","recommendation":"verify_complete_storage_inventory"}
    if management.get("status")!="healthy":
        return {**result,"status":"management_unverified","recommendation":"inspect_nas_reachability"}
    row=rows.get(("service_healthy",target["service"]),{})
    if ("service_healthy",target["service"]) in duplicates or not fresh(row):
        return {**result,"status":"service_state_unknown"}
    if row.get("status")=="observed_normal" and service.get("status")=="healthy":
        return {**result,"status":"service_healthy","recommendation":"observe"}
    if row.get("status")=="observed_normal" and service.get("status")=="unhealthy":
        return {**result,"status":"application_unreachable","recommendation":"inspect_plex_network_and_application"}
    if row.get("status")=="health_warning" and service.get("status")=="unhealthy":
        return {**result,"status":"service_recovery_review_candidate","recommendation":"verify_package_state_and_supported_start_method"}
    return {**result,"status":"service_evidence_conflict"}
