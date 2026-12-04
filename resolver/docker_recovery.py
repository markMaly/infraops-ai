"""Fixed monitoring-container recovery enrollment and independent probe evidence."""
import re
DOCKER_RECOVERY_SERVICES=frozenset(("alloy","loki","cadvisor"))
def docker_recovery_enrollment(entries):
    if not isinstance(entries,list) or len(entries)>3:
        raise ValueError("Invalid container enrollment")
    result={}
    services=set()
    probes=set()
    for e in entries:
        if not isinstance(e,dict) or set(e)!={"instance","service","probe"}:
            raise ValueError("Invalid container target")
        i,s,p=e["instance"],e["service"],e["probe"]
        if not isinstance(i,str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",i) or i in result or not isinstance(s,str) or s not in DOCKER_RECOVERY_SERVICES or s in services or not isinstance(p,str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",p) or p in probes:
            raise ValueError("Invalid container identity")
        result[i]=dict(e)
        services.add(s)
        probes.add(p)
    return result

def match_docker_recovery(labels,enrollment):
    if not isinstance(labels,dict) or labels.get("alertname")!="InfraOps monitoring container stopped" or labels.get("infraops_action")!="recover_container" or not isinstance(labels.get("instance"),str):
        return None
    target=enrollment.get(labels["instance"])
    return target if target and labels.get("service")==target["service"] else None


def docker_operation_matches(operation,case,service,container_id,scope="docker"):
    """Exact dispatch and executor audit binding, never infer from a healthy container."""
    import hashlib
    if scope not in ("docker","cloudflared") or (scope=="cloudflared" and service!="cloudflared"):
        return False
    if not isinstance(operation,dict) or not isinstance(case,dict) or type(case.get("generation")) is not int or case["generation"]<1 or type(case.get("attempts")) is not int or case["attempts"]!=1 or not isinstance(case.get("id"),str):
        return False
    expected=hashlib.sha256((case["id"]+":"+scope+":"+str(case["generation"])).encode()).hexdigest()
    request,before,results=(operation.get(k) for k in ("request","before","results"))
    return (case.get("operation")==expected==operation.get("id")
            and operation.get("kind")=="automatic_docker_start" and operation.get("status")=="executed"
            and operation.get("approval_source")=="full_auto"
            and isinstance(request,dict) and request.get("selector")==service and request.get("operation")=="Start stopped container"
            and isinstance(container_id,str) and bool(re.fullmatch(r"[a-f0-9]{64}",container_id))
            and isinstance(before,dict) and before.get("id")==container_id and before.get("status")=="exited" and before.get("running") is False
            and isinstance(results,dict) and results.get("transaction_status")=="process_verified" and results.get("process_verified") is True)
