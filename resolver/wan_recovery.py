"""Read-only WAN recovery diagnosis; never modifies routing or failover policy."""
import re
import math

def wan_recovery_enrollment(entries):
    if not isinstance(entries,list) or len(entries)>8:
        raise ValueError("Invalid WAN recovery enrollment")
    result={}
    for e in entries:
        if not isinstance(e,dict) or set(e)!={"instance","primary","backup","lan_probe"}:
            raise ValueError("Invalid WAN recovery binding")
        if not all(isinstance(v,str) and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",v) for v in e.values()) or e["primary"]==e["backup"] or e["instance"] in result:
            raise ValueError("Invalid WAN identity")
        result[e["instance"]]=dict(e)
    return result

def wan_recovery_diagnose(binding,snapshot,lan):
    base={"primary":binding["primary"],"backup":binding["backup"],"authority":"none","automatic_write":False}
    by_id={r["id"]:r for r in snapshot if isinstance(r,dict) and isinstance(r.get("id"),str)}
    p=by_id.get(binding["primary"],{})
    b=by_id.get(binding["backup"],{})
    primary,backup=p.get("status","unknown"),b.get("status","unknown")
    result={**base,"primary_status":primary,"backup_status":backup,"lan_status":lan.get("status","unknown"),"recommendation":"collect_evidence"}
    if result["lan_status"]!="healthy":
        return {**result,"status":"lan_or_management_unverified"}
    if primary=="dns_failure_suspected":
        return {**result,"status":"dns_failure_suspected","recommendation":"diagnose_dns_without_wan_switch"}
    if primary=="healthy":
        return {**result,"status":"primary_path_healthy","recommendation":"verify_client_routing_and_policy"}
    if primary=="path_unreachable" and p.get("persistent_warning") is True:
        if backup=="healthy":
            return {**result,"status":"primary_path_failed_backup_observed_healthy","recommendation":"inspect_existing_failover_policy"}
        if backup=="intentionally_inactive":
            return {**result,"status":"primary_failed_backup_intentionally_inactive","recommendation":"operator_review"}
        if backup=="path_unreachable" and b.get("persistent_warning") is True:
            return {**result,"status":"both_paths_unreachable","recommendation":"inspect_shared_gateway_power_and_provider_paths"}
    if primary=="partial_connectivity":
        return {**result,"status":"partial_connectivity","recommendation":"inspect_loss_and_path_specific_targets"}
    return {**result,"status":"insufficient_evidence"}
