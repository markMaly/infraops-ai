"""Read-only HC3 reachability using encrypted profiles and independently enrolled HTTPS origins."""
import base64
import json
import re
import ssl
import sqlite3
import time
import urllib.request
from urllib.parse import urlsplit
from contextlib import closing

class FibaroHealthNoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def fibaro_health_enrollment(entries,integration_enrollment):
    if not isinstance(entries,list) or len(entries)>8 or not isinstance(integration_enrollment,list):
        raise ValueError("Invalid HC3 enrollment")
    result=[]
    seen=set()
    for entry in entries:
        if not isinstance(entry,dict) or set(entry)!={"device","ids"}:
            raise ValueError("Invalid HC3 target")
        device,ids=entry["device"],entry["ids"]
        if not isinstance(device,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",device) or device in seen or not isinstance(ids,list) or len(ids)>100 or any(type(i) is not int or not 1<=i<=2147483647 for i in ids) or len(set(ids))!=len(ids):
            raise ValueError("Invalid HC3 device IDs")
        matches=[e for e in integration_enrollment if e.get("integration")=="fibaro" and e.get("device")==device]
        if len(matches)!=1:
            raise ValueError("HC3 requires unique trusted integration enrollment")
        origin=matches[0]["endpoint"]
        p=urlsplit(origin)
        if p.scheme!="https" or not p.hostname or p.username or p.password or p.query or p.fragment or p.path not in ("","/"):
            raise ValueError("Invalid enrolled HTTPS origin")
        seen.add(device)
        result.append({"device":device,"ids":list(ids),"endpoint":origin.rstrip("/"),"ca_file":matches[0].get("ca_file")})
    return result

def fibaro_health_read(spec,profile):
    if profile["endpoint"].rstrip("/")!=spec["endpoint"]:
        raise ValueError("Credential origin differs from enrollment")
    auth=base64.b64encode((profile["username"]+":"+profile["password"]).encode()).decode("ascii")
    context=ssl.create_default_context(cafile=spec.get("ca_file"))
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),FibaroHealthNoRedirect(),urllib.request.HTTPSHandler(context=context))
    req=urllib.request.Request(spec["endpoint"]+"/api/devices",headers={"Authorization":"Basic "+auth,"Accept":"application/json"},method="GET")
    with opener.open(req,timeout=8) as response:
        if response.status!=200:
            raise ValueError("HC3 response unavailable")
        raw=response.read(2097153)
    if len(raw)>2097152:
        raise ValueError("HC3 response limit")
    data=json.loads(raw)
    if not isinstance(data,list) or len(data)>10000:
        raise ValueError("Invalid HC3 inventory")
    return data

def fibaro_health_project(spec,data):
    if not isinstance(data,list):
        raise ValueError("Invalid HC3 inventory")
    # Never retain raw device properties, names, variables, actions or credentials.
    wanted=set(spec["ids"])
    index={}
    for item in data:
        if not isinstance(item,dict) or type(item.get("id")) is not int or item["id"] not in wanted:
            continue
        ident=item["id"]
        if ident in index:
            raise ValueError("Duplicate HC3 identity")
        index[ident]=item
    resources=[]
    for ident in sorted(wanted):
        item=index.get(ident)
        status="not_observed"
        quick_app=None
        if item is not None:
            interfaces=item.get("interfaces")
            quick_app="quickApp" in interfaces if isinstance(interfaces,list) else None
            props=item.get("properties")
            dead=props.get("dead") if isinstance(props,dict) else None
            if item.get("enabled") is False:
                status="disabled"
            elif dead is True:
                status="reported_unreachable"
            elif dead is False:
                status="reported_reachable"
            else:
                status="unknown"
        resources.append({"id":ident,"status":status,"quick_app":quick_app})
    return {"controller":"api_reachable","resources":resources,"authority":"none","automatic_repair":False}

def fibaro_health_collect(database,entries,integration_enrollment,service,reader=fibaro_health_read,now=None):
    now=time.time() if now is None else now
    specs=fibaro_health_enrollment(entries,integration_enrollment)
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("CREATE TABLE IF NOT EXISTS fibaro_health_latest (device TEXT PRIMARY KEY,observed REAL,result TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS fibaro_health_history (seq INTEGER PRIMARY KEY,device TEXT,resource INTEGER,status TEXT,observed REAL)")
    active=set()
    for spec in specs:
        device=spec["device"]
        active.add(device)
        try:
            profile=service.resolve_for_adapter("fibaro",device)
            result=fibaro_health_project(spec,reader(spec,profile))
        except Exception:
            result={"controller":"unavailable","resources":[{"id":i,"status":"unknown","quick_app":None} for i in sorted(spec["ids"])],"authority":"none","automatic_repair":False}
        with closing(sqlite3.connect(database)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            prior=db.execute("SELECT observed,result FROM fibaro_health_latest WHERE device=?",(device,)).fetchone()
            if prior and prior[0]>=now:
                continue
            old=json.loads(prior[1]) if prior else {}
            statuses={r["id"]:r["status"] for r in old.get("resources",[])}
            if old.get("controller")!=result["controller"]:
                db.execute("INSERT INTO fibaro_health_history(device,resource,status,observed) VALUES (?,NULL,?,?)",(device,result["controller"],now))
            for r in result["resources"]:
                if statuses.get(r["id"])!=r["status"]:
                    db.execute("INSERT INTO fibaro_health_history(device,resource,status,observed) VALUES (?,?,?,?)",(device,r["id"],r["status"],now))
            db.execute("INSERT OR REPLACE INTO fibaro_health_latest VALUES (?,?,?)",(device,now,json.dumps(result)))
    with closing(sqlite3.connect(database)) as db,db:
        for (device,) in db.execute("SELECT device FROM fibaro_health_latest").fetchall():
            if device not in active:
                db.execute("DELETE FROM fibaro_health_latest WHERE device=? AND observed<=?",(device,now))
        db.execute("DELETE FROM fibaro_health_history WHERE seq < (SELECT COALESCE(MAX(seq),0)-9999 FROM fibaro_health_history)")

def fibaro_health_snapshot(database,now=None):
    now=time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='fibaro_health_latest'").fetchone():
            return {"controllers":[],"history":[],"authority":"none"}
        controllers=[]
        for device,stamp,raw in db.execute("SELECT device,observed,result FROM fibaro_health_latest ORDER BY device LIMIT 8"):
            result=json.loads(raw)
            if not -5<=now-stamp<=600:
                result["controller"]="stale"
                result["resources"]=[{"id":r["id"],"status":"stale","quick_app":None} for r in result["resources"]]
            controllers.append({"device":device,"observed":stamp,**result})
        history=[dict(zip(("device","resource","status","observed"),r)) for r in db.execute("SELECT device,resource,status,observed FROM fibaro_health_history ORDER BY seq DESC LIMIT 100")]
    return {"controllers":controllers,"history":history,"authority":"none"}

def fibaro_health_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_FIBARO_HEALTH_ENABLED")=="1":
                service,_=integration_context()
                fibaro_health_collect(DB,json.loads(os.environ.get("INFRAOPS_FIBARO_HEALTH_ENROLLMENT","[]")),json.loads(os.environ.get("INFRAOPS_INTEGRATION_ENROLLMENT","[]")),service)
        except Exception as exc:
            print("Fibaro health:",type(exc).__name__,flush=True)
        time.sleep(120)
