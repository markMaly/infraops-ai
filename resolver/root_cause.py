"""Conservative correlation of active alerts using administrator-enrolled dependencies.
A correlation is a hypothesis, never authorization or proof of root cause.
"""
import re
import math

def root_cause_candidates(cases, dependencies, now, window=300):
    if not isinstance(dependencies,dict) or len(dependencies)>200:
        raise ValueError("Invalid dependency enrollment")
    def valid_name(name):
        return isinstance(name,str) and bool(re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}",name))
    graph={}
    for device,parents in dependencies.items():
        if not valid_name(device) or not isinstance(parents,list) or len(parents)>32 or not all(valid_name(p) and p!=device for p in parents):
            raise ValueError("Invalid dependency edge")
        graph[device]=set(parents)
    # Reject cycles rather than rank a device as its own upstream dependency.
    visited=set()
    active=set()
    def visit(node):
        if node in active:
            raise ValueError("Dependency cycle")
        if node in visited:
            return
        active.add(node)
        for parent in graph.get(node,()):
            visit(parent)
        active.remove(node)
        visited.add(node)
    for node in graph:
        visit(node)
    eligible=[]
    for case in cases[:200]:
        if case.get("grafana")!="firing" or case.get("phase") in ("resolved","observing"):
            continue
        stamp=case.get("started")
        if type(stamp) not in (float,int) or not math.isfinite(stamp) or stamp>now+5:
            continue
        device=case.get("device")
        if valid_name(device):
            eligible.append(case)
    results={}
    for child in eligible:
        ancestors=set()
        todo=list(graph.get(child["device"],()))
        while todo:
            node=todo.pop()
            if node not in ancestors:
                ancestors.add(node)
                todo.extend(graph.get(node,()))
        hypotheses=[]
        for parent in eligible:
            if parent["id"]==child["id"] or parent["device"] not in ancestors:
                continue
            delta=child["started"]-parent["started"]
            if not -30<=delta<=window:
                continue
            hypotheses.append({"incident":parent["id"],"generation":parent["generation"],"device":parent["device"],"reason":"enrolled_upstream_dependency","delta_seconds":round(delta,1),"confidence":"candidate"})
        if hypotheses:
            results[child["id"]]=sorted(hypotheses,key=lambda x:(x["device"] not in graph.get(child["device"],()),abs(x["delta_seconds"]),x["incident"]))[:5]
    return results

def prioritize_due_cases(cases, correlations):
    """Stable order: upstream candidates before dependent work, only among due cases.
    Verification and pending approvals keep priority; nothing is suppressed.
    """
    by_id={c["id"]:c for c in cases}
    remaining=list(cases)
    done=set()
    ordered=[]
    while remaining:
        ready=[c for c in remaining if c.get("phase") in ("verifying","awaiting_approval","verification_review") or not any(p["incident"] in by_id and p["incident"] not in done and p["generation"]==by_id[p["incident"]]["generation"] for p in correlations.get(c["id"],[]))]
        if not ready:
            ready=remaining
        selected=min(ready,key=lambda c:(c.get("phase") not in ("verifying","awaiting_approval","verification_review"),c["next_at"],c["id"]))
        ordered.append(selected)
        done.add(selected["id"])
        remaining.remove(selected)
    return ordered

def upstream_wait_seconds(case, candidates, now, max_wait=120):
    """Short, bounded diagnostic hold, never indefinitely suppress a child alert."""
    if case.get("phase")!="resolving" or case.get("operation") or case.get("attempts") or case.get("grafana")!="firing":
        return 0
    age=max(0,now-case["started"])
    return min(30,max(0,max_wait-age)) if any(p.get("active_repair") is True for p in candidates) else 0
