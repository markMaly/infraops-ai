"""Static production catalog. Unimplemented operations are never advertised as executable."""
import re
from copy import deepcopy

_AUTONOMOUS_CATALOG={
    "alloy_start":{"kind":"write","alertname":"InfraOps Alloy stopped","action":"start_alloy",
        "target":"executor_enrolled_alloy","adapter":"full_auto_docker_start",
        "preconditions":["container_exited","fresh_prometheus_down"],
        "verification":["container_running","fresh_prometheus_up","executor_execution_confirmed"],
        "risk":"service_recovery","rollback_tested":False,"rollback":None,
        "execution_status":"enrolled_manual_proposal","automatic_executor_verified":False},
    "technitium_service_recovery":{"kind":"write","execution_status":"enrolled_manual_proposal","rollback_tested":False},
    "mikrotik_link_recovery":{"kind":"write","execution_status":"diagnostic_only","rollback_tested":False},
    "ubuntu_service_recovery":{"kind":"write","execution_status":"enrolled_manual_proposal","rollback_tested":False},
    "fibaro_health":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "device_classification":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "zyxel_wifi":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "wifi_rf_optimizer":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "port_intelligence":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "multiwan_intelligence":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "connectivity_investigation":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "fibaro_twin":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "smarthome_integration_health":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "netatmo_heating":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "smarthome_dependency_recovery":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "smarthome_battery":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "smarthome_dashboard":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "raspberry_pi_fleet":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "technitium_fleet":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "nuc_control_plane":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "qnap_storage":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "plex_media":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "hdhomerun_tv":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "site_architecture":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "malachov_integration":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "remote_site_agent":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "cross_site_connectivity":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "distributed_incidents":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "cross_site_dr":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "personalized_awareness":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "nl_investigation":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "personal_dashboard":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "infrastructure_briefing":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "voice_interface":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "maintenance_calendar":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "local_ai_hardware":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "ai_compute_scheduler":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "infra_model_evaluation":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "local_model_finetune":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "engineering_backlog":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "infrastructure_evolution":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "continuous_inspection":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "hidden_problem_detection":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "root_cause_discovery":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "diagnostic_workflow_selection":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "incident_evidence_confidence":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "recovery_eligibility":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "mikrotik_router_health":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "mikrotik_port_recovery":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "mikrotik_poe_recovery":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "mikrotik_config_drift_recovery":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "mikrotik_script_recovery":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "mikrotik_management_path":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "wan_autonomous_healing":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "offline_independence":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "platform_reliability":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "advanced_diagnostics":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "operational_memory_advanced":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "infrastructure_simulation":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "personal_automation":{"kind":"read","execution_status":"diagnostic_only","rollback_tested":False},
    "qnap_service_recovery":{"kind":"write","execution_status":"diagnostic_only","rollback_tested":False},
}

_AGENT_CAPABILITIES={
    "network":{"devices":("mikrotik","wan","zyxel"),"diagnostics":("network_link","wan_health","device_classification","zyxel_wifi","wifi_rf","port_intelligence","multiwan_intelligence","connectivity_investigation","mikrotik_router_health","mikrotik_port_recovery","mikrotik_poe_recovery","mikrotik_config_drift_recovery","mikrotik_script_recovery","mikrotik_management_path","wan_autonomous_healing"),"writes":("mikrotik_link_recovery",),"physical_acceptance":False},
    "smarthome":{"devices":("fibaro","netatmo"),"diagnostics":("fibaro_health","fibaro_twin","smarthome_integration_health","netatmo_heating","smarthome_dependency_recovery","smarthome_battery","smarthome_dashboard"),"writes":(),"physical_acceptance":False},
    "dns":{"devices":("technitium","raspberry_pi"),"diagnostics":("dns_udp","dns_dot","dns_doh","technitium_fleet","raspberry_pi_fleet"),"writes":("technitium_service_recovery",),"physical_acceptance":False},
    "security":{"devices":("certificates","compliance"),"diagnostics":("certificate_health","compliance_read"),"writes":(),"physical_acceptance":False},
    "storage":{"devices":("qnap",),"diagnostics":("nas_health","capacity","qnap_storage","plex_media","hdhomerun_tv"),"writes":("qnap_service_recovery",),"physical_acceptance":False},
    "control_plane":{"devices":("nuc",),"diagnostics":("nuc_control_plane",),"writes":(),"physical_acceptance":False},
    "multisite":{"devices":("bernolakovo","malachov","remote_agent"),"diagnostics":("site_architecture","malachov_integration","remote_site_agent","cross_site_connectivity","distributed_incidents","cross_site_dr"),"writes":(),"physical_acceptance":False},
    "personal":{"devices":("owner_context",),"diagnostics":("personalized_awareness","nl_investigation","personal_dashboard","infrastructure_briefing","voice_interface","maintenance_calendar"),"writes":(),"physical_acceptance":False},
    "local_ai":{"devices":("nuc","future_gpu"),"diagnostics":("local_ai_hardware","ai_compute_scheduler","infra_model_evaluation","local_model_finetune"),"writes":(),"physical_acceptance":False},
    "engineering":{"devices":("platform",),"diagnostics":("engineering_backlog","infrastructure_evolution"),"writes":(),"physical_acceptance":False},
    "discovery":{"devices":("all",),"diagnostics":("continuous_inspection","hidden_problem_detection","root_cause_discovery","diagnostic_workflow_selection","incident_evidence_confidence","recovery_eligibility","advanced_diagnostics"),"writes":(),"physical_acceptance":False},
    "monitoring":{"devices":("alloy","prometheus","grafana","loki"),"diagnostics":("application","monitoring"),"writes":("alloy_start",),"physical_acceptance":False},
    "incident":{"devices":("resolver",),"diagnostics":("rca","troubleshooting","distributed_incidents","root_cause_discovery","incident_evidence_confidence","recovery_eligibility","advanced_diagnostics"),"writes":(),"physical_acceptance":False},
    "change":{"devices":("desired_state",),"diagnostics":("change_impact","infrastructure_simulation"),"writes":(),"physical_acceptance":False},
    "knowledge":{"devices":("knowledge_graph",),"diagnostics":("infrastructure_knowledge","operational_memory_advanced"),"writes":(),"physical_acceptance":False},
    "independence":{"devices":("nuc","raspberry_pi","platform"),"diagnostics":("offline_independence","platform_reliability"),"writes":(),"physical_acceptance":False},
    "automation":{"devices":("owner_context",),"diagnostics":("personal_automation"),"writes":(),"physical_acceptance":False},
    "optimization":{"devices":("capacity",),"diagnostics":("capacity","cost"),"writes":(),"physical_acceptance":False},
    "supervisor":{"devices":("all",),"diagnostics":("arbitrate","review"),"writes":(),"physical_acceptance":False},
}

def autonomous_catalog():
    return [{"id":name,**deepcopy(spec)} for name,spec in _AUTONOMOUS_CATALOG.items()]

def agent_capability_registry(availability=None,reliability=None):
    """Registry of agent capabilities. Unregistered operations must be rejected by callers."""
    availability=availability if isinstance(availability,dict) else {}
    reliability=reliability if isinstance(reliability,dict) else {}
    rows=[]
    for agent,spec in _AGENT_CAPABILITIES.items():
        writes=[]
        for op in spec["writes"]:
            catalog=_AUTONOMOUS_CATALOG.get(op)
            if not catalog:
                continue
            writes.append({"operation":op,"execution_status":catalog.get("execution_status","diagnostic_only"),"permissions":catalog.get("kind","read")})
        rows.append({
            "agent":agent,
            "supported_devices":list(spec["devices"]),
            "supported_diagnostics":list(spec["diagnostics"]),
            "supported_writes":writes,
            "required_permissions":sorted({w["permissions"] for w in writes}) or ["read"],
            "adapter_version":"v235",
            "physical_acceptance":bool(spec["physical_acceptance"]),
            "historical_reliability":reliability.get(agent,"unknown"),
            "current_availability":availability.get(agent,"unknown"),
            "authority":"none",
        })
    return rows

def agent_operation_registered(agent,operation,kind="diagnostics"):
    if agent not in _AGENT_CAPABILITIES or not isinstance(operation,str):
        return False
    spec=_AGENT_CAPABILITIES[agent]
    if kind=="writes":
        return operation in spec["writes"] and operation in _AUTONOMOUS_CATALOG
    if kind=="diagnostics":
        return operation in spec["diagnostics"]
    return False

def match_registered_runbook(labels):
    if not isinstance(labels,dict):
        return None
    for name,spec in _AUTONOMOUS_CATALOG.items():
        # Identify enrolled actions by alert labels; execution_status still gates write RPCs.
        if "alertname" in spec and "action" in spec and labels.get("alertname")==spec["alertname"] and labels.get("infraops_action")==spec["action"]:
            return name
    return None

def registered_legacy_request(name,dispatch_id):
    spec=_AUTONOMOUS_CATALOG.get(name)
    if not spec or spec["execution_status"]!="legacy_approval" or not isinstance(dispatch_id,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch_id):
        raise ValueError("Unregistered runbook or dispatch ID")
    return {"_ui":"incident_runbook","incident":dispatch_id,"alertname":spec["alertname"],"action":spec["action"]}
