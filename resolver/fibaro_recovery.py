"""Read-only Quick App diagnosis with independent functional and dependency probes."""
import math
import re

def fibaro_recovery_enrollment(entries):
    if not isinstance(entries,list) or len(entries)>30:
        raise ValueError("Invalid Quick App recovery enrollment")
    result={}
    pairs=set()
    used=set()
    valid=lambda v:isinstance(v,str) and bool(re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",v))
    for e in entries:
        if not isinstance(e,dict) or set(e)!={"instance","device","id","functional_probe","dependency_probes","expected_enabled","critical"}:
            raise ValueError("Invalid Quick App specification")
        if not all(valid(e[k]) for k in ("instance","device","functional_probe")) or type(e["id"]) is not int or not 1<=e["id"]<=2147483647 or type(e["expected_enabled"]) is not bool or type(e["critical"]) is not bool:
            raise ValueError("Invalid Quick App identity")
        deps=e["dependency_probes"]
        if not isinstance(deps,list) or not 1<=len(deps)<=5 or not all(valid(v) for v in deps) or len(set(deps))!=len(deps) or e["functional_probe"] in deps:
            raise ValueError("Independent dependencies required")
        pair=(e["device"],e["id"])
        if e["instance"] in result or pair in pairs or e["functional_probe"] in used:
            raise ValueError("Duplicate Quick App enrollment")
        pairs.add(pair)
        used.add(e["functional_probe"])
        result[e["instance"]]=dict(e)
    # A functional probe may not also stand in for an upstream dependency.
    if any(used.intersection(e["dependency_probes"]) for e in result.values()):
        raise ValueError("Functional and dependency probe identities overlap")
    return result

def fibaro_recovery_diagnose(target,snapshot,functional,dependencies,now):
    base={"device":target["device"],"id":target["id"],"authority":"none","automatic_write":False,"status":"unknown","recommendation":"collect_evidence"}
    if target["expected_enabled"] is not True:
        return {**base,"status":"intentionally_inactive","recommendation":"no_change"}
    rows=[r for r in snapshot.get("controllers",[]) if isinstance(r,dict) and r.get("device")==target["device"]]
    if len(rows)!=1:
        return {**base,"status":"controller_unverified"}
    controller=rows[0]
    stamp=controller.get("observed")
    if controller.get("controller")!="api_reachable" or type(stamp) not in (int,float) or not math.isfinite(stamp) or not -5<=now-stamp<=180:
        return {**base,"status":"controller_unverified","recommendation":"inspect_controller_connectivity"}
    resources=[r for r in controller.get("resources",[]) if isinstance(r,dict) and r.get("id")==target["id"]]
    if len(resources)!=1 or resources[0].get("quick_app") is not True:
        return {**base,"status":"quick_app_identity_unverified"}
    resource=resources[0]
    reported=resource.get("status")
    base.update(reported_status=reported if reported in ("disabled","reported_unreachable","reported_reachable","unknown") else "unknown")
    if reported=="disabled":
        return {**base,"status":"quick_app_disabled","recommendation":"review_maintenance_intent"}
    if target["critical"]:
        return {**base,"status":"protected_quick_app","recommendation":"operator_review"}
    if set(dependencies)!=set(target["dependency_probes"]):
        return {**base,"status":"dependency_evidence_missing"}
    def fresh_status(v):
        if not isinstance(v,dict):
            return "unknown"
        t=v.get("sample_time")
        if type(t) not in (int,float) or not math.isfinite(t) or not -5<=now-t<=120:
            return "unknown"
        return v.get("status") if v.get("status") in ("healthy","unhealthy") else "unknown"
    states=[fresh_status(v) for v in dependencies.values()]
    base["dependency_failed_count"]=states.count("unhealthy")
    base["dependency_unknown_count"]=states.count("unknown")
    if "unhealthy" in states:
        return {**base,"status":"upstream_dependency_failed","recommendation":"diagnose_upstream_before_quick_app"}
    if "unknown" in states:
        return {**base,"status":"dependency_evidence_missing"}
    health=fresh_status(functional)
    if health=="healthy":
        return {**base,"status":"functional_health_observed","recommendation":"observe"}
    if health!="unhealthy":
        return {**base,"status":"functional_health_unverified"}
    if reported not in ("reported_reachable","reported_unreachable","unknown"):
        return {**base,"status":"quick_app_state_unverified"}
    return {**base,"status":"quick_app_failure_review_candidate","recommendation":"inspect_quick_app_logs_and_supported_recovery"}
