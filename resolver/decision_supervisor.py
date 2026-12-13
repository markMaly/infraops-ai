"""Deterministic arbitration of agent recommendations. Agreement never authorizes writes."""
import math
import re

PRIORITY={"critical":0,"high":1,"medium":2,"low":3,"unknown":4}

def _valid_rec(row):
    if not isinstance(row,dict):
        return False
    payload=row.get("payload") if "payload" in row else row
    if not isinstance(payload,dict):
        return False
    action=payload.get("action")
    target=payload.get("target")
    risk=payload.get("risk","unknown")
    confidence=payload.get("confidence","candidate")
    if not isinstance(action,str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}",action):
        return False
    if not isinstance(target,str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}",target):
        return False
    if risk not in PRIORITY or confidence not in ("candidate","supported_candidate","operator_confirmed"):
        return False
    return True

def arbitrate_recommendations(recommendations,policy=None):
    """Select at most one advisory recommendation. Never grants execution authority."""
    policy=policy if isinstance(policy,dict) else {}
    emergency_stop=policy.get("emergency_stop") is True
    auto_mode=policy.get("auto_mode","safe")
    items=[]
    for row in recommendations[:50]:
        if not _valid_rec(row):
            continue
        payload=row.get("payload") if "payload" in row and isinstance(row.get("payload"),dict) else row
        items.append({
            "sender":row.get("sender"),
            "action":payload["action"],
            "target":payload["target"],
            "risk":payload.get("risk","unknown"),
            "confidence":payload.get("confidence","candidate"),
            "domain":payload.get("domain","unknown"),
            "requires_write":payload.get("requires_write") is True,
        })
    conflicts=[]
    by_target={}
    for item in items:
        by_target.setdefault(item["target"],[]).append(item)
    for target,group in by_target.items():
        actions={g["action"] for g in group}
        if len(actions)>1:
            conflicts.append({"type":"conflicting_recommendations","target":target,"actions":sorted(actions)})
        if sum(1 for g in group if g["requires_write"])>1:
            conflicts.append({"type":"duplicate_recovery_requests","target":target})
    ownership={}
    for item in items:
        key=(item["domain"],item["target"])
        ownership.setdefault(key,set()).add(item["sender"])
    for key,senders in ownership.items():
        if len(senders)>1 and any(i["requires_write"] for i in items if (i["domain"],i["target"])==key):
            conflicts.append({"type":"resource_ownership_conflict","domain":key[0],"target":key[1],"agents":sorted(x for x in senders if x)})
    ranked=sorted(items,key=lambda i:(PRIORITY.get(i["risk"],4),0 if i["confidence"]=="supported_candidate" else 1,i["target"],i["action"]))
    selected=None
    selected_source=None
    # SEC-09: never select write recommendations from model/agent arbitration.
    # Low-risk *advisory* (non-write) selection remains; writes need independent authz.
    if not emergency_stop and auto_mode in ("safe","full") and ranked:
        for candidate in ranked:
            if candidate["requires_write"] is True:
                continue
            if candidate["risk"] not in ("low","medium"):
                continue
            if any(
                c["type"] in ("conflicting_recommendations","resource_ownership_conflict","duplicate_recovery_requests")
                and c.get("target")==candidate["target"]
                for c in conflicts
            ):
                continue
            selected={**candidate,"selected":True}
            selected_source=candidate
            break
    return {
        "selected":selected,
        "rejected":[{**i,"selected":False} for i in ranked if i is not selected_source][:20],
        "conflicts":conflicts[:20],
        "policy":{"emergency_stop":emergency_stop,"auto_mode":auto_mode},
        "execution_authorized":False,
        "authority":"none",
        "writes_require_independent_authz":True,
    }

def supervisor_safety_gate(decision):
    """Fail closed: supervisor output is advisory unless an external policy authorizes a write."""
    return isinstance(decision,dict) and decision.get("authority")=="none" and decision.get("execution_authorized") is False
