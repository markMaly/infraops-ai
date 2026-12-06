"""Conservative blast-radius analysis based on explicit directed dependencies.

Physical adjacency and inferred links are not sufficient to authorize a write.
The result is a planning hypothesis, never independent management-path proof.
"""
import re

DEPENDENCY_KINDS=frozenset(("mandatory","optional","redundant","management","network","storage","authentication"))

def change_impact(target, dependencies, critical, management, operation_scope, edge_kinds=None, monitoring=None, recovery=None):
    def valid(value):
        return isinstance(value,str) and bool(re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}",value))
    if not valid(target) or not isinstance(dependencies,dict) or len(dependencies)>200:
        raise ValueError("Invalid impact enrollment")
    if operation_scope not in ("service","connectivity","configuration"):
        raise ValueError("Unknown operation scope")
    if any(not isinstance(group,list) or len(group)>200 or not all(valid(v) for v in group) for group in (critical,management)):
        raise ValueError("Invalid protected inventory")
    monitoring=[] if monitoring is None else monitoring
    recovery=[] if recovery is None else recovery
    if any(not isinstance(group,list) or len(group)>200 or not all(valid(v) for v in group) for group in (monitoring,recovery)):
        raise ValueError("Invalid impact inventory")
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
    typed=dependency_edge_kinds(dependencies,edge_kinds)
    affected=set()
    depth={target:0}
    todo=[target]
    while todo:
        node=todo.pop()
        if node not in affected:
            affected.add(node)
            for child in reverse.get(node,()):
                depth[child]=max(depth.get(child,0),depth[node]+1)
                todo.append(child)
    enrolled=target in nodes
    protected=sorted(affected.intersection(critical))
    management_affected=sorted(affected.intersection(management))
    monitoring_affected=sorted(affected.intersection(monitoring))
    recovery_affected=sorted(affected.intersection(recovery))
    risk="unknown" if not enrolled else "critical" if protected or management_affected or recovery_affected else "elevated" if len(affected)>1 or operation_scope!="service" or monitoring_affected else "limited"
    cascading_depth=max(depth.values()) if depth else 0
    downtime="unknown" if risk=="unknown" else "extended" if risk=="critical" or cascading_depth>=3 else "brief" if risk=="elevated" or cascading_depth>=1 else "minimal"
    return {"target":target,"scope":operation_scope,"enrolled":enrolled,"affected":sorted(affected),"critical_affected":protected,"management_affected":management_affected,"monitoring_affected":monitoring_affected,"recovery_capability_affected":recovery_affected,"cascading_depth":cascading_depth,"expected_downtime_class":downtime,"edge_kinds":typed,"risk":risk,"requires_independent_management_check":True,"authority":"none"}

def dependency_edge_kinds(dependencies,edge_kinds=None):
    """Optional typed edges for enrolled dependencies. Missing kinds default to mandatory."""
    if edge_kinds is None:
        return [{"source":p,"target":d,"kind":"mandatory"} for d,parents in sorted(dependencies.items()) for p in sorted(parents)]
    if not isinstance(edge_kinds,dict) or len(edge_kinds)>200:
        raise ValueError("Invalid dependency edge kinds")
    result=[]
    for device,parents in dependencies.items():
        kinds=edge_kinds.get(device,{})
        if not isinstance(kinds,dict) or len(kinds)>32:
            raise ValueError("Invalid dependency edge kinds")
        for parent in parents:
            kind=kinds.get(parent,"mandatory")
            if kind not in DEPENDENCY_KINDS:
                raise ValueError("Unknown dependency kind")
            result.append({"source":parent,"target":device,"kind":kind})
        if set(kinds)-set(parents):
            raise ValueError("Edge kind without enrolled parent")
    return sorted(result,key=lambda e:(e["target"],e["source"],e["kind"]))

def impact_policy_gate(result, management_verified):
    """Enrolled write precheck. Unknown/critical blast radius and recovery-path loss fail closed."""
    return (isinstance(result,dict) and result.get("enrolled") is True and result.get("risk") in ("limited","elevated")
            and not result.get("critical_affected") and not result.get("management_affected")
            and not result.get("recovery_capability_affected") and management_verified is True)

def enrolled_write_impact_gate(target, dependencies, critical, management, operation_scope, management_verified, monitoring=None, recovery=None, edge_kinds=None):
    """Shared precheck for enrolled automatic writes. Never grants authority by itself."""
    return impact_policy_gate(change_impact(target,dependencies,critical,management,operation_scope,edge_kinds=edge_kinds,monitoring=monitoring,recovery=recovery),management_verified)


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
