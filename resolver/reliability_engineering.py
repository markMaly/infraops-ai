"""Reliability objectives, SPOF analysis, recovery capability matrix, and resilience scores."""
import math
import re

def service_slo_enrollment(entries):
    if not isinstance(entries,list) or len(entries)>40:
        raise ValueError("Invalid SLO enrollment")
    result={}
    for entry in entries:
        if not isinstance(entry,dict) or set(entry)!={"service","sli","objective","window_hours"}:
            raise ValueError("Invalid SLO entry")
        service,sli,objective,window=entry["service"],entry["sli"],entry["objective"],entry["window_hours"]
        if not isinstance(service,str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}",service) or service in result:
            raise ValueError("Invalid SLO service")
        if sli not in ("availability","latency","error_rate","data_freshness","recovery_duration","backup_readiness"):
            raise ValueError("Invalid SLI")
        if type(objective) not in (int,float) or not math.isfinite(objective) or not 0<objective<=100:
            raise ValueError("Invalid SLO objective")
        if type(window) is not int or not 1<=window<=720:
            raise ValueError("Invalid SLO window")
        result[service]={"sli":sli,"objective":float(objective),"window_hours":window}
    return result

def evaluate_error_budget(service,slo,measured,now=None):
    if not isinstance(slo,dict) or slo.get("sli") not in ("availability","latency","error_rate","data_freshness","recovery_duration","backup_readiness"):
        raise ValueError("Invalid SLO")
    if type(measured) not in (int,float) or not math.isfinite(measured):
        return {"service":service,"status":"unknown","error_budget_remaining":None,"authority":"none"}
    objective=slo["objective"]
    # Higher-is-better SLIs vs lower-is-better SLIs.
    # Error budget is the allowed miss versus objective on a 0-100 scale.
    budget=max(0.0,100.0-objective) if slo["sli"] not in ("latency","error_rate","recovery_duration") else objective
    if slo["sli"] in ("latency","error_rate","recovery_duration"):
        status="breached" if measured>objective else "healthy"
        consumed=max(0.0,measured-objective)
        remaining=max(0.0,budget-consumed)
    else:
        status="breached" if measured<objective else "healthy"
        consumed=max(0.0,objective-measured)
        remaining=max(0.0,budget-consumed)
    return {"service":service,"sli":slo["sli"],"objective":objective,"measured":measured,"status":status,"error_budget_remaining":round(remaining,3),"authority":"none"}

def detect_spofs(dependencies,critical=None,management=None,monitoring=None,recovery=None):
    """Single points of failure from enrolled dependency topology. Advisory only."""
    if not isinstance(dependencies,dict) or len(dependencies)>200:
        raise ValueError("Invalid dependency enrollment")
    critical=set(critical or [])
    management=set(management or [])
    monitoring=set(monitoring or [])
    recovery=set(recovery or [])
    reverse={}
    for device,parents in dependencies.items():
        if not isinstance(device,str) or not isinstance(parents,list):
            raise ValueError("Invalid dependency")
        for parent in parents:
            reverse.setdefault(parent,set()).add(device)
    findings=[]
    for parent,children in sorted(reverse.items()):
        if len(children)<2:
            continue
        shared_with=sorted(children)
        kinds=[]
        if parent in critical or children.intersection(critical):
            kinds.append("shared_critical_path")
        if parent in management or children.intersection(management):
            kinds.append("shared_management_path")
        if parent in monitoring or children.intersection(monitoring):
            kinds.append("shared_monitoring_dependency")
        if parent in recovery or children.intersection(recovery):
            kinds.append("shared_recovery_dependency")
        if not kinds:
            kinds.append("shared_dependency")
        findings.append({"node":parent,"dependents":shared_with,"kinds":kinds,"recommendation":"add_redundant_path","authority":"none"})
    # Nodes that many services require with no alternate enrolled parent.
    for device,parents in sorted(dependencies.items()):
        if len(parents)==1:
            findings.append({"node":parents[0],"dependents":[device],"kinds":["single_upstream"],"recommendation":"enroll_redundant_dependency","authority":"none"})
    # Dedupe by node+kind signature.
    seen=set()
    unique=[]
    for row in findings:
        key=(row["node"],tuple(row["kinds"]),tuple(row["dependents"]))
        if key in seen:
            continue
        seen.add(key)
        unique.append(row)
    return {"spofs":unique[:100],"authority":"none"}

def recovery_capability_matrix(components):
    """Aggregate recovery capability signals. Missing evidence lowers confidence."""
    if not isinstance(components,dict):
        raise ValueError("Invalid recovery capability components")
    required=("management_access","credentials_valid","backups_accessible","adapters_enrolled","dependencies_available","independent_verification","emergency_stop_functional")
    rows={}
    missing=[]
    for key in required:
        value=components.get(key)
        if value is True:
            rows[key]="available"
        elif value is False:
            rows[key]="unavailable"
            missing.append(key)
        else:
            rows[key]="unknown"
            missing.append(key)
    status="ready" if not missing else "degraded" if any(rows[k]=="unavailable" for k in required) else "incomplete_evidence"
    return {"capabilities":rows,"missing_or_unknown":missing,"status":status,"restore_verified":False,"authority":"none"}

def resilience_score(evidence):
    """Explainable resilience score from evidence. Missing data reduces confidence, not fake health."""
    if not isinstance(evidence,dict):
        raise ValueError("Invalid resilience evidence")
    factors=[]
    def add(name,value,weight):
        if value is None:
            factors.append({"factor":name,"score":None,"weight":weight,"note":"missing_evidence"})
            return
        if type(value) not in (int,float) or not math.isfinite(value):
            factors.append({"factor":name,"score":None,"weight":weight,"note":"invalid_evidence"})
            return
        factors.append({"factor":name,"score":max(0.0,min(100.0,float(value))),"weight":weight,"note":"observed"})
    add("redundancy",evidence.get("redundancy"),2)
    add("failure_isolation",evidence.get("failure_isolation"),2)
    add("backup_integrity",evidence.get("backup_integrity"),2)
    add("recovery_readiness",evidence.get("recovery_readiness"),3)
    add("management_independence",evidence.get("management_independence"),3)
    add("historical_reliability",evidence.get("historical_reliability"),2)
    complexity=evidence.get("dependency_complexity")
    if type(complexity) in (int,float) and math.isfinite(complexity):
        add("dependency_complexity",max(0.0,100.0-min(100.0,float(complexity))),1)
    else:
        add("dependency_complexity",None,1)
    known=[f for f in factors if f["score"] is not None]
    if not known:
        return {"score":None,"confidence":"none","factors":factors,"improvements":[{"factor":f["factor"],"impact":"high"} for f in factors],"authority":"none"}
    total_w=sum(f["weight"] for f in known)
    score=round(sum(f["score"]*f["weight"] for f in known)/total_w,2)
    missing=len(factors)-len(known)
    confidence="high" if missing==0 else "medium" if missing<=2 else "low"
    improvements=sorted([{"factor":f["factor"],"impact":"high" if f["score"] is None or f["score"]<50 else "medium","score":f["score"]} for f in factors],key=lambda x:(0 if x["impact"]=="high" else 1,x["score"] if x["score"] is not None else -1))
    return {"score":score,"confidence":confidence,"factors":factors,"improvements":improvements[:8],"authority":"none"}
