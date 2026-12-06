"""Fixed recovery scenario definitions; observational until physical acceptance.

Service start is not reversible configuration repair. Never stop a recovered
service merely to compensate a later failure. These runbooks define ordering,
independent evidence and operator escalation, not executable write authority.
"""
import hashlib
import json

RECOVERY_SCENARIOS = {
    "dns-redundancy-v1": (
        ("dns1", "technitium", (), "dns1"),
        ("dns2", "technitium", ("dns1",), "dns2"),
    ),
    "monitoring-recovery-v1": (
        ("prometheus", "docker", (), "prometheus"),
        ("loki", "docker", (), "loki"),
        ("alloy", "docker", ("prometheus", "loki"), "alloy"),
        ("grafana", "docker", ("prometheus", "loki"), "grafana"),
    ),
}

def recovery_scenario(name):
    if not isinstance(name,str) or name not in RECOVERY_SCENARIOS:
        raise ValueError("Unknown compiled scenario")
    steps=[{"target":target,"kind":kind,"depends_on":list(dependencies),"probe":probe}
           for target,kind,dependencies,probe in RECOVERY_SCENARIOS[name]]
    payload={"name":name,"steps":steps,"mode":"observe_and_escalate",
             "automatic_replay":False,"rollback_authorized":False,"authority":"none"}
    payload["contract_sha256"]=hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    return payload

def recovery_scenario_assess(name,observations):
    """Dependency-aware diagnosis from exact independently enrolled observations.

    Unknown upstream evidence blocks downstream recommendations. The result is
    advisory, even when a target is stopped and all dependencies are healthy.
    """
    contract=recovery_scenario(name)
    if not isinstance(observations,dict) or set(observations)!={s["target"] for s in contract["steps"]}:
        raise ValueError("Incomplete scenario evidence")
    states={}
    findings=[]
    for step in contract["steps"]:
        target=step["target"]
        obs=observations[target]
        if not isinstance(obs,dict) or set(obs)!={"process","application"} or obs["process"] not in ("running","stopped","unknown") or obs["application"] not in ("healthy","unhealthy","unknown"):
            raise ValueError("Invalid scenario observation")
        if obs=={"process":"running","application":"healthy"}:
            status="healthy"
        elif any(states[d]!="healthy" for d in step["depends_on"]):
            status="dependency_blocked"
        elif obs=={"process":"stopped","application":"unhealthy"}:
            status="recovery_candidate_operator_review"
        else:
            status="evidence_unavailable_or_conflicting"
        states[target]=status
        findings.append({"target":target,"status":status})
    return {"scenario":name,"contract_sha256":contract["contract_sha256"],
            "findings":findings,"healthy":all(s=="healthy" for s in states.values()),
            "authority":"none","automatic_replay":False,"requires_operator_review":any(s!="healthy" for s in states.values())}
