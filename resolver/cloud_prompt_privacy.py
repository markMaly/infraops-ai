"""Strict cloud diagnostic projection. Never sanitize arbitrary text by regex."""
import json

CLOUD_CATEGORIES={
    ("InfraOps Alloy stopped","start_alloy"):"alloy_service_recovery",
    ("InfraOps Technitium stopped","recover_technitium"):"dns_service_recovery",
    ("InfraOps Linux service stopped","recover_linux_service"):"linux_service_recovery",
    ("InfraOps monitoring container stopped","recover_container"):"container_recovery",
}
def cloud_diagnostic_prompt(stage,labels,outcomes):
    if stage not in ("analysis","resolution","verification") or not isinstance(labels,dict):
        raise ValueError("Invalid cloud diagnostic context")
    name,action=labels.get("alertname"),labels.get("infraops_action")
    category=CLOUD_CATEGORIES.get((name,action),"unclassified_infrastructure_incident") if isinstance(name,str) and isinstance(action,str) else "unclassified_infrastructure_incident"
    if not isinstance(outcomes,list) or len(outcomes)>10:
        raise ValueError("Invalid cloud outcome metadata")
    counts={"verified_repair":0,"observed_recovery":0,"escalated":0}
    for row in outcomes:
        if not isinstance(row,(tuple,list)) or len(row)!=2:
            raise ValueError("Invalid cloud outcome row")
        outcome,attempts=row
        if isinstance(outcome,str) and outcome in counts and type(attempts) is int and 0<=attempts<=20:
            counts[outcome]+=1
    # Only static taxonomy and coarse count buckets leave the local host.
    buckets={k:"none" if n==0 else "one" if n==1 else "multiple" for k,n in counts.items()}
    return ("Provide read-only general diagnostic advice; no commands or authority to execute. Stage: "+stage+
            ". Category: "+category+". Prior outcome frequencies: "+json.dumps(buckets,sort_keys=True)+
            ". Local evidence is withheld. Do not invent device identities, topology or verified causes.")
