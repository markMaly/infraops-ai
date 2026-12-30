"""Dependency graph vocabulary and identity helpers."""
import hashlib
import re

NODE_TYPES = (
    "SITE", "INTERNET_PROVIDER", "ROUTER", "SWITCH", "SWITCH_PORT", "VLAN", "ACCESS_POINT",
    "HOST", "VIRTUAL_MACHINE", "CONTAINER", "APPLICATION", "DATABASE", "STORAGE", "NETWORK_SHARE",
    "DNS_SERVER", "REVERSE_PROXY", "MONITORING_SERVICE", "SMART_HOME_CONTROLLER", "SMART_HOME_BRIDGE",
    "SMART_HOME_DEVICE", "AUTOMATION", "EXTERNAL_SERVICE",
)

REL_TYPES = (
    "CONNECTED_TO", "HOSTED_ON", "RUNS_ON", "DEPENDS_ON", "REQUIRES_NETWORK", "REQUIRES_DNS",
    "REQUIRES_STORAGE", "REQUIRES_DATABASE", "ROUTED_THROUGH", "RESOLVES_VIA", "STORED_ON",
    "MOUNTED_FROM", "AUTHENTICATES_VIA", "MONITORED_BY", "MANAGED_BY", "CONTROLLED_BY",
    "COMMUNICATES_VIA", "BACKED_UP_BY", "REDUNDANT_WITH", "FAILOVER_TO", "POWERED_BY",
    "POWERED_BY_POE", "TRIGGERED_BY", "TRIGGERS", "MEMBER_OF", "CONSUMES_DATA_FROM",
)

REL_ALIASES = {
    "RUNS_ON": "HOSTED_ON",
    "REQUIRES_STORAGE": "STORED_ON",
    "REQUIRES_DNS": "RESOLVES_VIA",
    "REQUIRES_NETWORK": "ROUTED_THROUGH",
    "POWERED_BY_POE": "POWERED_BY",
    "MANAGED_BY": "CONTROLLED_BY",
    "TRIGGERS": "TRIGGERED_BY",
}

CONFIDENCE = (
    "CONFIRMED", "OBSERVED", "INFERRED", "UNVERIFIED", "CONFLICTING", "STALE",
    "OPERATOR_CONFIRMED", "CONFIGURATION_VERIFIED", "UNKNOWN",
)

CONFIDENCE_MAP = {
    "OPERATOR_CONFIRMED": "CONFIRMED",
    "CONFIGURATION_VERIFIED": "CONFIRMED",
    "UNKNOWN": "UNVERIFIED",
}

STRENGTH = ("HARD", "SOFT", "OPTIONAL", "REDUNDANT", "UNKNOWN")

GROUP_OPS = ("ALL_OF", "ANY_OF", "N_OF_M", "AND", "OR")

LAYERS = {
    "L1": ("ROUTER", "SWITCH", "SWITCH_PORT", "ACCESS_POINT", "HOST", "STORAGE"),
    "L2": ("INTERNET_PROVIDER", "VLAN", "DNS_SERVER", "EXTERNAL_SERVICE"),
    "L3": ("VIRTUAL_MACHINE", "CONTAINER", "DATABASE", "NETWORK_SHARE", "STORAGE", "HOST"),
    "L4": ("APPLICATION", "MONITORING_SERVICE", "REVERSE_PROXY", "DNS_SERVER"),
    "L5": ("SMART_HOME_CONTROLLER", "SMART_HOME_BRIDGE", "SMART_HOME_DEVICE", "AUTOMATION"),
    "L6": ("SITE", "EXTERNAL_SERVICE", "APPLICATION"),
}

CASCADE_STATES = ("DIRECTLY_FAILED", "DEPENDENCY_IMPACTED", "DEGRADED", "REDUNDANCY_LOST", "AT_RISK", "UNAFFECTED", "UNKNOWN")

CRITICALITY_KINDS = ("mandatory", "optional", "redundant", "conditional", "monitoring", "management")

IMPACT_CLASSES = ("FULL_OUTAGE", "PARTIAL_OUTAGE", "DEGRADED", "REDUNDANCY_LOST", "NO_OBSERVED_IMPACT", "UNKNOWN_IMPACT")

DEPENDENCY_CRITICALITY_LEVELS = ("CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN")

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,128}")

FRESHNESS = {
    "topology_observations": 1800,
    "enrolled_dependencies": 86400,
    "docker_enrollment": 3600,
    "service_enrollment": 3600,
    "incident_correlation": 86400,
    "operator": 30 * 86400,
}

DISCOVERY_SOURCES = (
    "topology_observations", "topology_inventory", "dependency_memory", "enrolled_dependencies",
    "docker_enrollment", "service_enrollment", "incident_correlation",
    "mikrotik_neighbors", "linux_service_manager", "qnap_inventory", "smarthome_inventory",
    "monitoring_targets",
)

TRUSTED_TYPES = ("STORAGE", "DNS_SERVER", "ROUTER", "HOST", "APPLICATION", "CONTAINER", "INTERNET_PROVIDER", "SMART_HOME_CONTROLLER")

WHAT_IF_QUESTIONS = {
    "Čo sa stane, keď vypnem tento switch?": "remove_node",
    "Čo všetko závisí od QNAPu?": "dependents",
    "Čo prestane fungovať, keď vypnem NUC?": "remove_node",
    "Mám dostatočne redundantné DNS?": "redundancy",
    "Čo sa stane, keď vypadne Starlink?": "remove_node",
    "Ktoré zariadenie je najkritickejšie?": "criticality",
    "Čo sa stane, ak vypnem oba DNS servery?": "remove_nodes",
    "Čo všetko závisí od Fibara?": "dependents",
    "Prežije Malachov výpadok Bernolákova?": "site_failure",
}

def canonical_confidence(value):
    text = str(value or "UNVERIFIED")
    return CONFIDENCE_MAP.get(text, text if text in ("CONFIRMED", "OBSERVED", "INFERRED", "UNVERIFIED", "CONFLICTING", "STALE") else "UNVERIFIED")

def canonical_relation(value):
    text = str(value or "DEPENDS_ON")
    return text if text in REL_TYPES else "DEPENDS_ON"

def _edge_id(source, target, rel_type, site):
    return hashlib.sha256(("%s|%s|%s|%s" % (source, target, rel_type, site)).encode()).hexdigest()
