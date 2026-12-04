"""Static production catalog. Unimplemented operations are never advertised as executable."""
import re
from copy import deepcopy

_AUTONOMOUS_CATALOG={
    "alloy_start":{"kind":"write","alertname":"InfraOps Alloy stopped","action":"start_alloy",
        "target":"executor_enrolled_alloy","adapter":"legacy_incident_runbook",
        "preconditions":["container_exited","fresh_prometheus_down"],
        "verification":["container_running","fresh_prometheus_up","executor_execution_confirmed"],
        "risk":"service_recovery","rollback_tested":False,"rollback":None,
        "execution_status":"legacy_approval","automatic_executor_verified":False},
    "technitium_service_recovery":{"kind":"write","execution_status":"enrolled_manual_proposal","rollback_tested":False},
    "mikrotik_link_recovery":{"kind":"write","execution_status":"diagnostic_only","rollback_tested":False},
    "ubuntu_service_recovery":{"kind":"write","execution_status":"enrolled_manual_proposal","rollback_tested":False},
    "fibaro_health":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "qnap_service_recovery":{"kind":"write","execution_status":"diagnostic_only","rollback_tested":False},
}
def autonomous_catalog():
    return [{"id":name,**deepcopy(spec)} for name,spec in _AUTONOMOUS_CATALOG.items()]

def match_registered_runbook(labels):
    if not isinstance(labels,dict):
        return None
    for name,spec in _AUTONOMOUS_CATALOG.items():
        if spec["execution_status"]=="legacy_approval" and labels.get("alertname")==spec["alertname"] and labels.get("infraops_action")==spec["action"]:
            return name
    return None

def registered_legacy_request(name,dispatch_id):
    spec=_AUTONOMOUS_CATALOG.get(name)
    if not spec or spec["execution_status"]!="legacy_approval" or not isinstance(dispatch_id,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch_id):
        raise ValueError("Unregistered runbook or dispatch ID")
    return {"_ui":"incident_runbook","incident":dispatch_id,"alertname":spec["alertname"],"action":spec["action"]}
