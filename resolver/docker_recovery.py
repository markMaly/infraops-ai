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
