"""Explicit autonomy levels and safe degradation. Never bypasses stop/fencing/verification."""
import re

AUTONOMY_LEVELS={
    0:{"name":"read_only","allows":("observe",)},
    1:{"name":"diagnostic","allows":("observe","diagnose")},
    2:{"name":"recommend","allows":("observe","diagnose","recommend")},
    3:{"name":"operator_approved","allows":("observe","diagnose","recommend","execute_approved")},
    4:{"name":"policy_low_risk","allows":("observe","diagnose","recommend","execute_low_risk")},
    5:{"name":"coordinated_accepted","allows":("observe","diagnose","recommend","execute_accepted")},
}

def autonomy_level_enrollment(entries):
    if not isinstance(entries,dict) or len(entries)>100:
        raise ValueError("Invalid autonomy enrollment")
    result={}
    for domain,level in entries.items():
        if not isinstance(domain,str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}",domain):
            raise ValueError("Invalid autonomy domain")
        if type(level) is not int or level not in AUTONOMY_LEVELS:
            raise ValueError("Invalid autonomy level")
        result[domain]=level
    return result

def autonomy_allows(level,action):
    if type(level) is not int or level not in AUTONOMY_LEVELS:
        return False
    return action in AUTONOMY_LEVELS[level]["allows"]

def autonomy_gate(domain,levels,action,emergency_stop=False,fencing_ok=True,verification_possible=True):
    """No autonomy level may bypass Emergency Stop, fencing, or independent verification."""
    if emergency_stop is True:
        return {"allowed":False,"reason":"emergency_stop","authority":"none"}
    if action in ("execute_approved","execute_low_risk","execute_accepted") and fencing_ok is not True:
        return {"allowed":False,"reason":"fencing_unavailable","authority":"none"}
    if action in ("execute_approved","execute_low_risk","execute_accepted") and verification_possible is not True:
        return {"allowed":False,"reason":"verification_unavailable","authority":"none"}
    level=levels.get(domain,0) if isinstance(levels,dict) else 0
    allowed=autonomy_allows(level,action)
    return {"allowed":allowed,"domain":domain,"level":level,"action":action,"reason":None if allowed else "level_insufficient","authority":"none"}

def self_assessment(components):
    """Evaluate agent operational health and recommend autonomy demotion."""
    if not isinstance(components,dict):
        raise ValueError("Invalid self-assessment components")
    issues=[]
    mapping={
        "integrations":"missing_integrations",
        "database":"database_failures",
        "executor":"executor_unavailable",
        "inventory":"stale_inventory",
        "evidence":"insufficient_evidence",
        "model":"invalid_model_responses",
        "resources":"excessive_resource_usage",
        "budget":"exhausted_execution_budgets",
        "policy":"security_policy_violations",
    }
    for key,label in mapping.items():
        value=components.get(key)
        if value is False or value=="unhealthy" or value=="unavailable":
            issues.append(label)
        elif value is None or value=="unknown":
            issues.append(label)
    if components.get("policy") is False:
        max_level=0
    elif "executor_unavailable" in issues or "database_failures" in issues:
        max_level=0
    elif "missing_integrations" in issues or "stale_inventory" in issues or "insufficient_evidence" in issues:
        max_level=1
    elif "invalid_model_responses" in issues or "exhausted_execution_budgets" in issues:
        max_level=2
    else:
        max_level=5
    return {"issues":issues,"max_autonomy_level":max_level,"restore_requires_verified_prerequisites":True,"authority":"none"}

def restore_autonomy(current_level,target_level,prerequisites):
    if type(current_level) is not int or type(target_level) is not int or target_level not in AUTONOMY_LEVELS:
        raise ValueError("Invalid autonomy restoration")
    if not isinstance(prerequisites,dict):
        raise ValueError("Invalid autonomy prerequisites")
    required=("executor","database","fencing","verification","emergency_stop_clear")
    missing=[k for k in required if prerequisites.get(k) is not True]
    if missing or target_level>current_level and missing:
        return {"restored":False,"level":current_level,"missing":missing,"authority":"none"}
    if any(prerequisites.get(k) is not True for k in required):
        return {"restored":False,"level":current_level,"missing":missing,"authority":"none"}
    return {"restored":True,"level":target_level,"missing":[],"authority":"none"}
