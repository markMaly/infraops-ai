"""Read-only NAS health from explicitly normalized exporter metrics.

Exporter names below define an enrollment contract, not claims about native QNAP
metric availability. Missing data is unknown; no storage or service writes.
"""
import json
import math
import re
import sqlite3
import time
import urllib.request
import urllib.parse
from contextlib import closing

NAS_METRICS={"pool_healthy":"infraops_nas_pool_healthy","disk_healthy":"infraops_nas_disk_healthy","pool_used_percent":"infraops_nas_pool_used_percent","service_healthy":"infraops_nas_service_healthy"}

def nas_enrollment(entries):
    if not isinstance(entries,list) or len(entries)>40:
        raise ValueError("Invalid NAS enrollment")
    result=[]
    seen=set()
    for entry in entries:
        if not isinstance(entry,dict) or set(entry)!={"device","kind","resource","threshold"}:
            raise ValueError("Invalid NAS resource")
        d,k,r,t=(entry[x] for x in ("device","kind","resource","threshold"))
        if any(not isinstance(v,str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}",v) for v in (d,r)) or not isinstance(k,str) or k not in NAS_METRICS or (d,k,r) in seen:
            raise ValueError("Invalid NAS identity")
        if k=="pool_used_percent":
            if type(t) not in (int,float) or not 50<=t<=100:
                raise ValueError("Invalid capacity threshold")
        elif t is not None:
            raise ValueError("Unexpected health threshold")
        seen.add((d,k,r))
        result.append(dict(entry))
    return result

def nas_sample(spec,now):
    selector=NAS_METRICS[spec["kind"]]+'{job="infraops-nas",device='+json.dumps(spec["device"])+',resource='+json.dumps(spec["resource"])+'}'
    query='label_replace('+selector+',"infraops_sample","value","job",".*") or label_replace(timestamp('+selector+'),"infraops_sample","timestamp","job",".*")'
    class NoNasRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs):
            return None
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoNasRedirect())
    req=urllib.request.Request("http://prometheus:9090/api/v1/query?"+urllib.parse.urlencode({"query":query,"timeout":"5s"}))
    with opener.open(req,timeout=8) as response:
        raw=response.read(65537)
    if len(raw)>65536:
        raise ValueError("NAS response limit")
    data=json.loads(raw)
    if data.get("status")!="success" or data.get("data",{}).get("resultType")!="vector":
        raise ValueError("NAS metric unavailable")
    rows=data["data"]["result"]
    if len(rows)!=2:
        raise ValueError("Expected unique NAS series")
    values={}
    for row in rows:
        metric=row["metric"]
        if metric.get("device")!=spec["device"] or metric.get("resource")!=spec["resource"] or metric.get("job")!="infraops-nas":
            raise ValueError("NAS identity mismatch")
        values[metric["infraops_sample"]]=float(row["value"][1])
    if set(values)!={"value","timestamp"}:
        raise ValueError("Missing NAS evidence")
    return values["value"],values["timestamp"]

def nas_classify(spec,sample,now):
    result={**spec,"status":"unknown","value":None,"sample_time":None,"authority":"none","automatic_repair":False}
    try:
        v,t=sample
        if type(v) not in (int,float) or type(t) not in (int,float) or not math.isfinite(v) or not math.isfinite(t) or not -5<=now-t<=300:
            return result
        if spec["kind"]=="pool_used_percent":
            if not 0<=v<=100:
                return result
            status="capacity_warning" if v>=spec["threshold"] else "observed_normal"
        else:
            if v not in (0,1):
                return result
            status="health_warning" if v==0 else "observed_normal"
        return {**result,"status":status,"value":v,"sample_time":t}
    except (ValueError,TypeError):
        return result

def nas_collect(database,enrollment,reader=nas_sample,now=None):
    now=time.time() if now is None else now
    specs=nas_enrollment(enrollment)
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("CREATE TABLE IF NOT EXISTS nas_health_latest (device TEXT,kind TEXT,resource TEXT,observed REAL,result TEXT,PRIMARY KEY(device,kind,resource))")
        db.execute("CREATE TABLE IF NOT EXISTS nas_health_history (seq INTEGER PRIMARY KEY,device TEXT,kind TEXT,resource TEXT,status TEXT,observed REAL)")
    active=set()
    for spec in specs:
        key=tuple(spec[k] for k in ("device","kind","resource"))
        active.add(key)
        try:
            sample=reader(spec,now)
        except Exception:
            sample=None
        result=nas_classify(spec,sample,now)
        with closing(sqlite3.connect(database)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            prior=db.execute("SELECT observed,result FROM nas_health_latest WHERE device=? AND kind=? AND resource=?",key).fetchone()
            if prior and prior[0]>=now:
                continue
            db.execute("INSERT OR REPLACE INTO nas_health_latest VALUES (?,?,?,?,?)",(*key,now,json.dumps(result)))
            if not prior or json.loads(prior[1])["status"]!=result["status"]:
                db.execute("INSERT INTO nas_health_history(device,kind,resource,status,observed) VALUES (?,?,?,?,?)",(*key,result["status"],now))
    with closing(sqlite3.connect(database)) as db,db:
        for key in db.execute("SELECT device,kind,resource FROM nas_health_latest").fetchall():
            if key not in active:
                db.execute("DELETE FROM nas_health_latest WHERE device=? AND kind=? AND resource=? AND observed<=?",(*key,now))
        db.execute("DELETE FROM nas_health_history WHERE seq < (SELECT COALESCE(MAX(seq),0)-9999 FROM nas_health_history)")

def nas_snapshot(database,now=None):
    now=time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='nas_health_latest'").fetchone():
            return {"resources":[],"history":[],"authority":"none"}
        resources=[]
        for d,k,r,t,raw in db.execute("SELECT device,kind,resource,observed,result FROM nas_health_latest ORDER BY device,kind,resource LIMIT 40"):
            result=json.loads(raw)
            sample=result.get("sample_time")
            if not -5<=now-t<=600 or (sample is not None and not -5<=now-sample<=300):
                result.update(status="stale",value=None,sample_time=None)
            resources.append(result)
        history=[dict(zip(("device","kind","resource","status","observed"),row)) for row in db.execute("SELECT device,kind,resource,status,observed FROM nas_health_history ORDER BY seq DESC LIMIT 100")]
    return {"resources":resources,"history":history,"authority":"none"}

def nas_health_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_NAS_HEALTH_ENABLED")=="1":
                nas_collect(DB,json.loads(os.environ.get("INFRAOPS_NAS_ENROLLMENT","[]")))
        except Exception as exc:
            print("NAS health:",type(exc).__name__,flush=True)
        time.sleep(120)
