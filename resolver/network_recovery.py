"""Network recovery planning only. No raw commands or configuration writes."""
import re

def network_recovery_enrollment(entries):
    if not isinstance(entries,list) or len(entries)>30:
        raise ValueError("Invalid network recovery enrollment")
    result={}
    for entry in entries:
        if not isinstance(entry,dict) or set(entry)!={"instance","device","interface","expected_enabled","role"}:
            raise ValueError("Invalid network enrollment")
        instance,device,port=(entry[k] for k in ("instance","device","interface"))
        if not isinstance(instance,str) or not re.fullmatch(r"[A-Za-z0-9_.:\[\]-]{1,128}",instance) or instance in result or any(not isinstance(v,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",v) for v in (device,port)):
            raise ValueError("Invalid network target")
        if type(entry["expected_enabled"]) is not bool or entry["role"] not in ("wan","access","uplink","management","standby"):
            raise ValueError("Invalid link role")
        result[instance]=dict(entry)
    return result

def match_network_recovery(labels,enrollment):
    if not isinstance(labels,dict) or labels.get("alertname")!="InfraOps MikroTik link down" or labels.get("infraops_action")!="recover_network_link" or not isinstance(labels.get("instance"),str):
        return None
    target=enrollment.get(labels["instance"])
    if target is None or labels.get("interface")!=target["interface"]:
        return None
    return dict(target)

def network_recovery_diagnose(target,rpc,impact):
    base={"device":target["device"],"interface":target["interface"],"role":target["role"],"authority":"none","automatic_write":False}
    try:
        state=rpc({"_ui":"routeros_link_read","device":target["device"],"interface":target["interface"]})
        if not isinstance(state,dict) or state.get("status")!="observed" or state.get("device")!=target["device"] or state.get("interface")!=target["interface"] or any(type(state.get(k)) is not bool for k in ("disabled","running")):
            raise ValueError("Unverified observation")
    except Exception:
        return {**base,"status":"unknown","recommendation":"collect_evidence"}
    if target["role"] in ("uplink","management","standby") or not target["expected_enabled"]:
        return {**base,"status":"protected_or_intentionally_disabled","recommendation":"operator_review"}
    if state["disabled"]:
        candidate=isinstance(impact,dict) and impact.get("enrolled") is True and impact.get("risk") in ("limited","elevated") and not impact.get("critical_affected") and not impact.get("management_affected")
        return {**base,"status":"administratively_disabled","recommendation":"review_enable_candidate" if candidate else "operator_review","impact":impact if isinstance(impact,dict) else {}}
    if not state["running"]:
        return {**base,"status":"physical_link_down","recommendation":"inspect_peer_cable_transceiver"}
    return {**base,"status":"link_running","recommendation":"verify_routing_and_end_to_end_health"}
