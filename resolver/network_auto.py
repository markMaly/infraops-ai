"""Independent endpoint evidence and explicit topology enrollment for access repair."""
import hashlib
import re
from .change_impact import change_impact,impact_policy_gate

def network_auto_enrollment(entries):
    if not isinstance(entries,list) or len(entries)>30:
        raise ValueError("Invalid network automatic enrollment")
    result={}
    pairs=set()
    probes=set()
    for e in entries:
        if not isinstance(e,dict) or set(e)!={"instance","device","interface","probe","topology_target"}:
            raise ValueError("Invalid access repair enrollment")
        if not all(isinstance(e[k],str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",e[k]) for k in ("device","interface","topology_target")) or not all(isinstance(e[k],str) and re.fullmatch(r"[A-Za-z0-9_.:/\[\]-]{1,128}",e[k]) for k in ("instance","probe")):
            raise ValueError("Invalid access target")
        pair=(e["device"],e["interface"])
        if e["instance"] in result or pair in pairs or e["probe"] in probes:
            raise ValueError("Duplicate access target or probe")
        pairs.add(pair)
        probes.add(e["probe"])
        result[e["instance"]]=dict(e)
    return result

def match_network_auto(target,enrollment):
    if not isinstance(target,dict) or target.get("role")!="access" or target.get("expected_enabled") is not True:
        return None
    e=enrollment.get(target["instance"])
    if not e or any(e[k]!=target[k] for k in ("device","interface")):
        return None
    return e

def network_target_key(target):
    return hashlib.sha256((target["device"]+":"+target["interface"]).encode()).hexdigest()

def network_auto_impact(target,dependencies,critical,management,management_verified=False,monitoring=None,recovery=None):
    """Fail closed through the shared blast-radius gate before access-port writes."""
    result=change_impact(target["topology_target"],dependencies,critical,management,"connectivity",monitoring=monitoring,recovery=recovery)
    return impact_policy_gate(result,management_verified) and target["device"] in dependencies.get(target["topology_target"],[])

def network_auto_observe(target,rpc,probe):
    try:
        state=rpc({"_ui":"routeros_link_read","device":target["device"],"interface":target["interface"]})
        if not isinstance(state,dict) or state.get("status")!="observed" or state.get("device")!=target["device"] or state.get("interface")!=target["interface"] or not isinstance(state.get("object_id"),str) or not re.fullmatch(r"\*[A-Fa-f0-9]{1,16}",state["object_id"]) or any(type(state.get(k)) is not bool for k in ("disabled","running")):
            return {"status":"unknown"}
        health=probe()
        if not isinstance(health,dict):
            return {"status":"unknown"}
        status="unknown"
        if state["disabled"] is True and state["running"] is False and health.get("status")=="unhealthy":
            status="repair_candidate"
        elif state["disabled"] is False and state["running"] is True and health.get("status")=="healthy":
            status="healthy"
        elif state["disabled"] is False and state["running"] is False:
            status="physical_link_down"
        return {"status":status,"object_id":state["object_id"],"sample_time":health.get("sample_time")}
    except Exception:
        return {"status":"unknown"}

def network_operation_matches(target,observation,operation,dispatch):
    if not isinstance(operation,dict) or operation.get("id")!=dispatch or operation.get("kind")!="automatic_access_enable" or operation.get("status")!="executed":
        return False
    request,before,results=operation.get("request"),operation.get("before"),operation.get("results")
    return operation.get("approval_source")=="full_auto" and isinstance(results,dict) and results.get("transaction_status")=="process_verified" and results.get("configuration_verified") is True and isinstance(request,dict) and request.get("operation")=="Enable enrolled access port" and isinstance(before,dict) and request.get("selector")==target["device"] and request.get("interface")==target["interface"] and before.get("object_id")==observation.get("object_id") and before.get("disabled") is True
