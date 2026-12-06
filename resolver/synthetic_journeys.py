"""Ordered synthetic user journeys over enrolled non-destructive probes.

Journeys measure path availability. They never authorize remediation.
"""
import math
import re
import time

def synthetic_journey_enrollment(entries):
    if not isinstance(entries,list) or len(entries)>20:
        raise ValueError("Invalid synthetic journey enrollment")
    result={}
    names=set()
    for entry in entries:
        if not isinstance(entry,dict) or set(entry)!={"name","steps"}:
            raise ValueError("Invalid synthetic journey")
        name,steps=entry["name"],entry["steps"]
        if not isinstance(name,str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}",name) or name in names:
            raise ValueError("Invalid synthetic journey name")
        if not isinstance(steps,list) or not 2<=len(steps)<=12:
            raise ValueError("Invalid synthetic journey steps")
        normalized=[]
        seen=set()
        for step in steps:
            if not isinstance(step,dict) or set(step)!={"id","probe"}:
                raise ValueError("Invalid synthetic journey step")
            sid,probe=step["id"],step["probe"]
            if not isinstance(sid,str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}",sid) or sid in seen:
                raise ValueError("Invalid synthetic journey step id")
            if not isinstance(probe,str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",probe):
                raise ValueError("Invalid synthetic journey probe")
            seen.add(sid)
            normalized.append({"id":sid,"probe":probe})
        names.add(name)
        result[name]=normalized
    return result

def evaluate_synthetic_journey(name,steps,probe_reader,after,now=None):
    """Run enrolled probes in order. A failed step stops the journey without side effects."""
    now=time.time() if now is None else now
    if not isinstance(name,str) or not isinstance(steps,list) or not steps:
        raise ValueError("Invalid synthetic journey evaluation")
    if type(after) not in (int,float) or not math.isfinite(after) or after>now:
        return {"name":name,"status":"unknown","steps":[],"authority":"none"}
    results=[]
    for step in steps:
        try:
            sample=probe_reader(step["probe"],after,now)
        except Exception:
            sample={"status":"unknown"}
        if not isinstance(sample,dict) or sample.get("status") not in ("healthy","unhealthy","unknown"):
            sample={"status":"unknown"}
        row={"id":step["id"],"probe":step["probe"],"status":sample["status"]}
        if type(sample.get("sample_time")) in (int,float) and math.isfinite(sample["sample_time"]):
            row["sample_time"]=sample["sample_time"]
        results.append(row)
        if sample["status"]!="healthy":
            return {"name":name,"status":sample["status"],"failed_step":step["id"],"steps":results,"authority":"none"}
    return {"name":name,"status":"healthy","steps":results,"authority":"none"}

def synthetic_journey_snapshot(enrollment,probe_reader,after,now=None):
    journeys=synthetic_journey_enrollment(enrollment) if not isinstance(enrollment,dict) else enrollment
    now=time.time() if now is None else now
    return {"journeys":[evaluate_synthetic_journey(name,steps,probe_reader,after,now) for name,steps in sorted(journeys.items())],"authority":"none"}
