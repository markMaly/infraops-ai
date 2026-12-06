"""Fixed recovery scenario definitions; observational until physical acceptance.

Service start is not reversible configuration repair. Never stop a recovered
service merely to compensate a later failure. These runbooks define ordering,
independent evidence and operator escalation, not executable write authority.
"""
import hashlib
import json

RECOVERY_SCENARIOS = {
    # DNS1 and DNS2 are redundant peers, not strict dependencies of each other.
    # Sequence order remains dns1 then dns2, but neither blocks the other on health.
    "dns-redundancy-v1": (
        ("dns1", "technitium", (), "dns1"),
        ("dns2", "technitium", (), "dns2"),
    ),
    # BUG-203: versioned peer-selectable contract — do not reinterpret v1 hashes.
    "dns-redundancy-v2": (
        ("dns1", "technitium", (), "dns1"),
        ("dns2", "technitium", (), "dns2"),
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
    if name == "dns-redundancy-v2":
        payload["peer_selection"] = True
        payload["protect_surviving_dns"] = True
        payload["redundancy_complete_requires_all"] = True
    payload["contract_sha256"]=hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(",",":")).encode()).hexdigest()
    return payload


def select_recoverable_dns_peers(observations, adapters_accepted=None):
    """Select recoverable DNS peers independently of fixed dns1→dns2 cursor (BUG-203).

    Returns ordered recoverable targets and whether redundancy is complete vs degraded.
    """
    if not isinstance(observations, dict):
        raise ValueError("Invalid observations")
    adapters_accepted = adapters_accepted if isinstance(adapters_accepted, dict) else {}
    order = []
    unreachable = []
    healthy = []
    for name in ("dns1", "dns2"):
        obs = observations.get(name)
        # REM-006: missing acceptance fails closed — never default to recoverable.
        accepted = adapters_accepted.get(name) is True
        if obs == "healthy":
            healthy.append(name)
            continue
        if obs == "stopped" and accepted:
            order.append(name)
            continue
        unreachable.append(name)
    return {
        "selected_order": order,
        "healthy": healthy,
        "unreachable": unreachable,
        "redundancy_complete": len(healthy) == 2 and not order and not unreachable,
        "degraded_redundancy": (bool(healthy) or bool(order)) and (len(healthy) < 2 or bool(unreachable) or bool(order)),
        "authority": "none",
    }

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


def recovery_scenario_observe(name,targets,service_reader,docker_reader,health_reader):
    """Observe fixed targets using trusted, separately enrolled identities."""
    contract=recovery_scenario(name)
    if not isinstance(targets,dict) or set(targets)!={s["target"] for s in contract["steps"]}:
        raise ValueError("Incomplete scenario enrollment")
    observations={}
    for step in contract["steps"]:
        target=step["target"]
        enrollment=targets[target]
        process=application="unknown"
        try:
            if step["kind"]=="technitium":
                if not isinstance(enrollment,dict) or enrollment.get("kind")!="technitium" or enrollment.get("dns_server")!=target:
                    raise ValueError("DNS enrollment mismatch")
                result=service_reader(enrollment)
                if result.get("status")=="healthy" and result.get("independent_health") is True:
                    process,application="running","healthy"
                elif result.get("status")=="stopped":
                    process,application="stopped","unhealthy"
            else:
                if enrollment!=target:
                    raise ValueError("Container enrollment mismatch")
                result=docker_reader(target)
                if result.get("service")==target:
                    if result.get("running") is True and result.get("status")=="running":
                        process="running"
                    elif result.get("running") is False and result.get("status")=="exited":
                        process="stopped"
                health=health_reader(target)
                if health.get("status") in ("healthy","unhealthy"):
                    application=health["status"]
        except Exception:
            pass
        observations[target]={"process":process,"application":application}
    return recovery_scenario_assess(name,observations)
