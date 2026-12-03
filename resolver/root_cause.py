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
