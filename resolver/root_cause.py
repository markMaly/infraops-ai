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

def prioritize_due_cases(cases, correlations, topology_levels=None):
    """Stable order: upstream candidates before dependent work, only among due cases.
    Verification and pending approvals keep priority; nothing is suppressed.

    Phase XXVII: optional topology_levels map (device→rank/level) further orders
    ready work without changing enrollment or suppressing phases.
    """
    by_id={c["id"]:c for c in cases}
    remaining=list(cases)
    done=set()
    ordered=[]
    topo=topology_levels if isinstance(topology_levels,dict) else {}
    def topology_rank(case):
        device=case.get("device") or case.get("target")
        info=topo.get(device) if device in topo else None
        if isinstance(info,dict):
            if type(info.get("rank")) in (int,float):
                return int(info["rank"])
            level=info.get("level")
            mapping={"P0":0,"P1":1,"P2":2,"P3":3,"P4":4,"P5":5,"P6":6,"UNKNOWN":7}
            return mapping.get(level,7)
        if type(info) in (int,float):
            return int(info)
        return 7
    while remaining:
        ready=[c for c in remaining if c.get("phase") in ("verifying","awaiting_approval","verification_review") or not any(p["incident"] in by_id and p["incident"] not in done and p["generation"]==by_id[p["incident"]]["generation"] for p in correlations.get(c["id"],[]))]
        if not ready:
            ready=remaining
        selected=min(ready,key=lambda c:(c.get("phase") not in ("verifying","awaiting_approval","verification_review"),topology_rank(c),c["next_at"],c["id"]))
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

def storm_parent_links(correlations, cases):
    """Advisory parent-incident links for alert storms. Children stay independent episodes."""
    by_id={c["id"]:c for c in cases if isinstance(c,dict) and isinstance(c.get("id"),str)}
    links={}
    for child_id,hypotheses in (correlations or {}).items():
        if not isinstance(child_id,str) or not isinstance(hypotheses,list) or not hypotheses:
            continue
        child=by_id.get(child_id)
        if not child or child.get("grafana")!="firing":
            continue
        parent=None
        for item in hypotheses[:5]:
            if not isinstance(item,dict):
                continue
            candidate=by_id.get(item.get("incident"))
            if not candidate or candidate.get("generation")!=item.get("generation"):
                continue
            if candidate.get("grafana")!="firing" or candidate.get("phase") in ("resolved","observing"):
                continue
            parent=item
            break
        if parent is None:
            continue
        siblings=sum(1 for other,rows in correlations.items() if other!=child_id and isinstance(rows,list)
                     and any(isinstance(r,dict) and r.get("incident")==parent["incident"] and r.get("generation")==parent.get("generation") for r in rows))
        links[child_id]={
            "parent_incident":parent["incident"],
            "parent_generation":parent.get("generation"),
            "parent_device":parent.get("device"),
            "reason":"enrolled_upstream_storm",
            "confidence":"candidate",
            "related_children":siblings,
            "suppress_child":False,
            "authority":"none",
        }
    return links

def first_write_deferred_for_storm(case, storm_links, candidates, now):
    """Defer only the first unresolved write while a storm parent is actively repairing."""
    if case.get("attempts") or case.get("operation"):
        return 0
    link=(storm_links or {}).get(case.get("id"))
    if not isinstance(link,dict) or link.get("suppress_child") is not False:
        return 0
    return upstream_wait_seconds(case,candidates,now)


def multi_app_correlation_plan(cases, dependencies, now, window=300):
    """Plan recovery order for multi-app alerts sharing one enrolled upstream.

    Children remain independent episodes (alerts are never closed/suppressed).
    Duplicate downstream *restarts* are denied: only the upstream may be the
    first mutation candidate; children defer writes while the parent is active.
    """
    correlations = root_cause_candidates(cases, dependencies, now, window=window)
    storm = storm_parent_links(correlations, cases)
    by_id = {c["id"]: c for c in cases if isinstance(c, dict) and isinstance(c.get("id"), str)}
    upstream_ids = []
    deferred = []
    for child_id, link in storm.items():
        parent_id = link.get("parent_incident")
        if parent_id in by_id and parent_id not in upstream_ids:
            upstream_ids.append(parent_id)
        deferred.append(
            {
                "incident": child_id,
                "generation": by_id.get(child_id, {}).get("generation"),
                "parent_incident": parent_id,
                "parent_generation": link.get("parent_generation"),
                "defer_first_write": True,
                "authorized_restart": False,
            }
        )
    ordered = prioritize_due_cases(
        [c for c in cases if isinstance(c, dict) and c.get("id") in set(upstream_ids) | {d["incident"] for d in deferred}],
        correlations,
    )
    return {
        "correlations": correlations,
        "storm_links": storm,
        "upstream_first": [c["id"] for c in ordered if c["id"] in upstream_ids],
        "deferred_children": deferred,
        "suppress_duplicate_downstream_restarts": True,
        "restart_all_downstream": False,
        "authorized_mutations": [],
        "authority": "none",
    }
