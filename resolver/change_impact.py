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
