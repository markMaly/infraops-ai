#!/usr/bin/env python3
"""Read-only native maintenance checkers using independently enrolled telemetry.
Install one fixed wrapper per profile. No command execution or device writes.
"""
import json
import math
import os
import re
import ssl
import stat
import sys
import time
import urllib.request
import urllib.parse
from concurrent.futures import ThreadPoolExecutor

CONFIG="/etc/infraops/native-health-check.json"
METRICS={"pool":"infraops_nas_pool_healthy","disk":"infraops_nas_disk_healthy","capacity":"infraops_nas_pool_used_percent","probe":"probe_success","backup_route":"infraops_wan_backup_route_active"}

class NativeNoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def load_config(path=CONFIG):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"r") as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o077:
            raise ValueError("Private configuration required")
        raw=f.read(16385)
        if len(raw)>16384:
            raise ValueError("Configuration limit")
        return validate(json.loads(raw))

def validate(c):
    if not isinstance(c,dict) or set(c)!={"kind","origin","accepted","series","capacity_limit"} or c["accepted"] is not True:
        raise ValueError("Checker not accepted")
    origin=urllib.parse.urlsplit(c["origin"])
    if origin.scheme!="https" or not origin.hostname or origin.username or origin.password or origin.path not in ("","/") or origin.query or origin.fragment:
        raise ValueError("Verified HTTPS telemetry required")
    kind=c["kind"]
    required={"plex":{"pool","disk","capacity"},"fibaro":{"dependency","application"},"wan":{"primary","backup","client","management","backup_route"}}.get(kind)
    if required is None or not isinstance(c["series"],list) or not 1<=len(c["series"])<=32:
        raise ValueError("Invalid checker inventory")
    roles={}
    seen=set()
    for s in c["series"]:
        if not isinstance(s,dict) or set(s)!={"role","labels"} or s["role"] not in required:
            raise ValueError("Unknown checker role")
        role=s["role"]
        metric=METRICS.get(role,METRICS["probe"])
        labels=s["labels"]
        keys={"job","device","resource"} if role in ("pool","disk","capacity") else {"job","instance"}
        if not isinstance(labels,dict) or set(labels)!=keys or any(not isinstance(v,str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",v) for v in labels.values()):
            raise ValueError("Invalid series identity")
        if role in ("pool","disk","capacity") and labels["job"]!="infraops-nas":
            raise ValueError("Invalid NAS exporter")
        identity=(metric,tuple(sorted(labels.items())))
        if identity in seen:
            raise ValueError("Duplicate evidence")
        seen.add(identity)
        roles.setdefault(role,[]).append(labels)
    if set(roles)!=required:
        raise ValueError("Incomplete inventory")
    if kind=="plex":
        def resources(role):
            return {(x["device"],x["resource"]) for x in roles[role]}
        if resources("pool")!=resources("capacity") or len({x["device"] for group in roles.values() for x in group})!=1 or type(c["capacity_limit"]) not in (int,float) or not 50<=c["capacity_limit"]<=95:
            raise ValueError("Incomplete storage inventory")
    elif c["capacity_limit"] is not None:
        raise ValueError("Unexpected capacity limit")
    if kind=="fibaro" and len(roles["application"])!=1:
        raise ValueError("Expected one Quick App probe")
    if kind=="wan" and (len(roles["primary"])<3 or len(roles["backup"])<3 or any(len(roles[r])!=1 for r in ("client","management","backup_route"))):
        raise ValueError("Incomplete WAN evidence")
    return c

def read_series(origin,s,now):
    metric=METRICS.get(s["role"],METRICS["probe"])
    labels=s["labels"]
    selector=metric+"{"+",".join(k+"="+json.dumps(v) for k,v in sorted(labels.items()))+"}"
    query='label_replace('+selector+',"infraops_sample","value","job",".*") or label_replace(timestamp('+selector+'),"infraops_sample","timestamp","job",".*")'
    context=ssl.create_default_context()
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NativeNoRedirect(),urllib.request.HTTPSHandler(context=context))
    with opener.open(origin.rstrip("/")+"/api/v1/query?"+urllib.parse.urlencode({"query":query,"time":str(now),"timeout":"2s"}),timeout=2) as response:
        raw=response.read(32769)
    if len(raw)>32768:
        raise ValueError("Response limit")
    payload=json.loads(raw)
    if payload.get("status")!="success" or payload.get("data",{}).get("resultType")!="vector":
        raise ValueError("Invalid telemetry response")
    rows=payload["data"]["result"]
    if len(rows)!=2:
        raise ValueError("Nonunique telemetry")
    values={}
    for row in rows:
        identity=row["metric"]
        tag=identity.get("infraops_sample")
        if tag not in ("value","timestamp") or tag in values or any(identity.get(k)!=v for k,v in labels.items()):
            raise ValueError("Telemetry identity mismatch")
        series={k:v for k,v in identity.items() if k not in ("infraops_sample","__name__")}
        if values and series!=series_labels:
            raise ValueError("Telemetry series mismatch")
        series_labels=series
        values[tag]=float(row["value"][1])
    return values["value"],values["timestamp"]

def classify(c,samples,now):
    validate(c)
    if len(samples)!=len(c["series"]):
        return "blocked"
    roles={}
    times=[]
    for spec,sample in zip(c["series"],samples):
        if not isinstance(sample,(tuple,list)) or len(sample)!=2:
            return "blocked"
        v,t=sample
        if not all(type(x) in (int,float) and math.isfinite(x) for x in (v,t)) or not 0<=now-t<=60:
            return "blocked"
        if spec["role"]=="capacity":
            if not 0<=v<c["capacity_limit"]:
                return "blocked"
        elif v not in (0,1):
            return "blocked"
        times.append(t)
        roles.setdefault(spec["role"],[]).append(v)
    if max(times)-min(times)>30:
        return "blocked"
    all_up=lambda r:all(v==1 for v in roles[r])
    if c["kind"]=="plex":
        return "healthy" if all_up("pool") and all_up("disk") else "blocked"
    if c["kind"]=="fibaro":
        return ("healthy" if all_up("application") else "dependencies_healthy_qa_failed") if all_up("dependency") else "blocked"
    if not all_up("backup") or not all_up("management"):
        return "blocked"
    if all_up("client") and all_up("backup_route"):
        return "client_healthy_backup_active"
    if all(v==0 for v in roles["primary"]) and roles["client"]==[0]:
        return "primary_failed_backup_healthy_client_failed"
    return "blocked"

def check(c,reader=read_series,clock=time.time):
    try:
        validate(c)
        now=clock()
        with ThreadPoolExecutor(max_workers=32) as pool:
            samples=list(pool.map(lambda s:reader(c["origin"],s,now),c["series"]))
        return classify(c,samples,clock())
    except Exception:
        return "blocked"

def main():
    try:
        if os.geteuid()!=0 or len(sys.argv)!=1:
            return 1
        print(check(load_config()))
        return 0
    except Exception:
        print("blocked")
        return 1

if __name__=="__main__":
    sys.exit(main())
