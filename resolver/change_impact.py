"""Conservative blast-radius analysis based on explicit directed dependencies.

Physical adjacency and inferred links are not sufficient to authorize a write.
The result is a planning hypothesis, never independent management-path proof.
"""
import re

def change_impact(target, dependencies, critical, management, operation_scope):
    def valid(value):
        return isinstance(value,str) and bool(re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}",value))
    if not valid(target) or not isinstance(dependencies,dict) or len(dependencies)>200:
        raise ValueError("Invalid impact enrollment")
    if operation_scope not in ("service","connectivity","configuration"):
        raise ValueError("Unknown operation scope")
    if any(not isinstance(group,list) or len(group)>200 or not all(valid(v) for v in group) for group in (critical,management)):
        raise ValueError("Invalid protected inventory")
    nodes=set(dependencies)
    reverse={}
    for device,parents in dependencies.items():
        if not valid(device) or not isinstance(parents,list) or len(parents)>32 or not all(valid(p) and p!=device for p in parents):
            raise ValueError("Invalid dependency")
        nodes.update(parents)
        for parent in parents:
            reverse.setdefault(parent,set()).add(device)
    if len(nodes)>1000:
        raise ValueError("Dependency inventory too large")
    # Kahn traversal detects cycles across the entire enrollment, including disconnected components.
    indegree={node:0 for node in nodes}
    for parent,children in reverse.items():
        for child in children:
            indegree[child]+=1
    queue=[n for n in nodes if indegree[n]==0]
    visited=0
    while queue:
        node=queue.pop()
        visited+=1
        for child in reverse.get(node,()):
            indegree[child]-=1
            if indegree[child]==0:
                queue.append(child)
    if visited!=len(nodes):
        raise ValueError("Dependency cycle")
    affected=set()
    todo=[target]
    while todo:
        node=todo.pop()
        if node not in affected:
            affected.add(node)
            todo.extend(reverse.get(node,()))
    enrolled=target in nodes
    protected=sorted(affected.intersection(critical))
    management_affected=sorted(affected.intersection(management))
    risk="unknown" if not enrolled else "critical" if protected or management_affected else "elevated" if len(affected)>1 or operation_scope!="service" else "limited"
    return {"target":target,"scope":operation_scope,"enrolled":enrolled,"affected":sorted(affected),"critical_affected":protected,"management_affected":management_affected,"risk":risk,"requires_independent_management_check":True,"authority":"none"}

def impact_policy_gate(result, management_verified):
    """For future executor adapters. Unknown/critical blast radius fails closed."""
    return isinstance(result,dict) and result.get("enrolled") is True and result.get("risk") in ("limited","elevated") and not result.get("critical_affected") and not result.get("management_affected") and management_verified is True


def redundancy_enrollment(dependencies,groups):
    """AND of required parents and independently enrolled N-of-M groups."""
    change_impact("validation-probe",dependencies,[],[],"service")
    if not isinstance(groups,dict) or len(groups)>200:
        raise ValueError("Invalid redundancy inventory")
    combined={k:list(v) for k,v in dependencies.items()}
    for device,entries in groups.items():
        if not isinstance(entries,list) or not 1<=len(entries)<=8:
            raise ValueError("Invalid redundancy groups")
        used=set(combined.get(device,[]))
        for entry in entries:
            if not isinstance(entry,dict) or set(entry)!={"members","minimum"}:
                raise ValueError("Invalid redundancy group")
            members,minimum=entry["members"],entry["minimum"]
            if not isinstance(members,list) or not 2<=len(members)<=16 or not all(isinstance(m,str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}",m) and m!=device for m in members) or len(set(members))!=len(members) or used.intersection(members) or type(minimum) is not int or not 1<=minimum<len(members):
                raise ValueError("Invalid redundant members or quorum")
            used.update(members)
        combined[device]=sorted(used)
    # Includes all possible dependency edges, even when a group could survive.
    change_impact("validation-probe",combined,[],[],"service")
    return combined

def redundant_change_impact(target,dependencies,critical,management,scope,groups,health=None,now=None):
    """Advisory simulation; never relax the conservative authorization result."""
    import math
    import time
    change_impact(target,dependencies,critical,management,scope)
    combined=redundancy_enrollment(dependencies,groups)
    base=change_impact(target,combined,critical,management,scope)
    now=time.time() if now is None else now
    health=health if isinstance(health,dict) else {}
    def healthy(node):
        row=health.get(node)
        if not isinstance(row,dict) or row.get("status")!="healthy":
            return False
        t=row.get("sample_time")
        return type(t) in (int,float) and math.isfinite(t) and 0<=now-t<=60
    affected={target}
    # Fixed point: propagate mandatory losses and lack of confirmed group quorum.
    for _ in range(len(combined)+1):
        changed=False
        for device in combined:
            if device in affected:
                continue
            if any(p in affected for p in dependencies.get(device,[])):
                affected.add(device)
                changed=True
                continue
            for group in groups.get(device,[]):
                members=group["members"]
                if any(m in affected for m in members) and sum(m not in affected and healthy(m) for m in members)<group["minimum"]:
                    affected.add(device)
                    changed=True
                    break
        if not changed:
            break
    # A directly healthy alternate may still depend on the target transitively.
    # Fixed point removes it once its own dependency loss is identified.
    return {**base,"simulated_affected":sorted(affected),"redundancy_preserved":sorted(set(base["affected"])-affected),"simulation_authority":"none","redundancy_evidence_required":True}
