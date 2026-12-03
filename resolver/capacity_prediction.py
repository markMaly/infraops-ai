"""Read-only bounded capacity forecasts from administrator-enrolled Prometheus series."""
import json
import math
import re
import sqlite3
import time
import urllib.request
import urllib.parse
from contextlib import closing

CAPACITY_METRICS={
    "disk_used_percent":("node_filesystem_avail_bytes","node_filesystem_size_bytes"),
    "memory_used_percent":("node_memory_MemAvailable_bytes","node_memory_MemTotal_bytes"),
}
class CapacityNoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def capacity_specs(enrollment):
    if not isinstance(enrollment,list) or len(enrollment)>20:
        raise ValueError("Invalid capacity enrollment")
    result=[]
    seen=set()
    for item in enrollment:
        if not isinstance(item,dict) or set(item)!={"id","kind","instance","mountpoint","threshold"}:
            raise ValueError("Invalid capacity metric")
        ident,kind,instance,mount,threshold=(item[k] for k in ("id","kind","instance","mountpoint","threshold"))
        if not isinstance(ident,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",ident) or ident in seen or kind not in CAPACITY_METRICS:
            raise ValueError("Invalid metric identity")
        if not isinstance(instance,str) or not re.fullmatch(r"[A-Za-z0-9_.:\[\]-]{1,128}",instance):
            raise ValueError("Invalid target selector")
        if not isinstance(mount,str) or (kind=="disk_used_percent" and not re.fullmatch(r"/[A-Za-z0-9_./-]{0,127}",mount)) or (kind=="memory_used_percent" and mount):
            raise ValueError("Invalid mountpoint")
        if type(threshold) not in (int,float) or not 50<=threshold<=100:
            raise ValueError("Invalid capacity threshold")
        selector="instance="+json.dumps(instance)
        if mount:
            selector+=",mountpoint="+json.dumps(mount)
        numerator,denominator=CAPACITY_METRICS[kind]
        expression="100 * (1 - "+numerator+"{"+selector+"} / "+denominator+"{"+selector+"})"
        result.append({"id":ident,"kind":kind,"threshold":threshold,"expression":expression})
        seen.add(ident)
    return result

def capacity_query(spec,now):
    params={"query":spec["expression"],"start":str(int(now-86400)),"end":str(int(now)),"step":"300","timeout":"8s"}
    request=urllib.request.Request("http://prometheus:9090/api/v1/query_range?"+urllib.parse.urlencode(params))
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),CapacityNoRedirect())
    with opener.open(request,timeout=10) as response:
        raw=response.read(524289)
    if len(raw)>524288:
        raise ValueError("Capacity response too large")
    data=json.loads(raw)
    if data.get("status")!="success" or data.get("data",{}).get("resultType")!="matrix":
        raise ValueError("Capacity series unavailable")
    series=data["data"].get("result")
    if not isinstance(series,list) or len(series)!=1:
        raise ValueError("Expected exactly one enrolled series")
    return series[0]["values"]

def forecast_capacity(samples,threshold,now):
    if not isinstance(samples,list) or len(samples)>300 or type(threshold) not in (float,int) or not 50<=threshold<=100:
        raise ValueError("Invalid forecast input")
    points={}
    for sample in samples:
        try:
            t,v=map(float,sample)
            if math.isfinite(t) and math.isfinite(v) and now-86405<=t<=now+5 and 0<=v<=100:
                points[t]=v
        except (ValueError,TypeError):
            continue
    pts=sorted(points.items())
    result={"status":"insufficient_evidence","samples":len(pts),"threshold":threshold,"current":None,"slope_percent_per_hour":None,"eta_hours":None,"fit_r2":None,"authority":"none"}
    if not pts or now-pts[-1][0]>600:
        return result
    current=pts[-1][1]
    result["current"]=round(current,2)
    if current>=threshold:
        result["status"]="threshold_exceeded"
        return result
    if len(pts)<48 or pts[-1][0]-pts[0][0]<72000 or any(b[0]-a[0]>1800 for a,b in zip(pts,pts[1:])):
        return result
    x=[(t-pts[-1][0])/3600 for t,v in pts]
    y=[v for t,v in pts]
    mx=sum(x)/len(x);my=sum(y)/len(y)
    variance=sum((v-mx)**2 for v in x)
    slope=sum((a-mx)*(b-my) for a,b in zip(x,y))/variance
    intercept=my-slope*mx
    total=sum((v-my)**2 for v in y)
    r2=1-sum((b-(intercept+slope*a))**2 for a,b in zip(x,y))/total if total>0 else 0
    result.update(slope_percent_per_hour=round(slope,4),fit_r2=round(max(0,r2),3),status="stable_or_uncertain")
    if slope>=0.05 and r2>=0.7:
        eta=(threshold-current)/slope
        if eta<=72:
            result.update(status="projected_threshold",eta_hours=round(eta,2))
    return result

def capacity_collect(database,enrollment,query=capacity_query,now=None):
    now=time.time() if now is None else now
    specs=capacity_specs(enrollment)
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("CREATE TABLE IF NOT EXISTS capacity_forecasts (id TEXT PRIMARY KEY,kind TEXT,observed REAL,result TEXT)")
    for spec in specs:
        try:
            result=forecast_capacity(query(spec,now),spec["threshold"],now)
        except Exception:
            result={"status":"unavailable","authority":"none"}
        with closing(sqlite3.connect(database)) as db,db:
            db.execute("INSERT INTO capacity_forecasts VALUES (?,?,?,?) ON CONFLICT(id) DO UPDATE SET kind=excluded.kind,observed=excluded.observed,result=excluded.result WHERE excluded.observed>=capacity_forecasts.observed",(spec["id"],spec["kind"],now,json.dumps(result)))
    with closing(sqlite3.connect(database)) as db,db:
        enrolled={s["id"] for s in specs}
        for (ident,) in db.execute("SELECT id FROM capacity_forecasts").fetchall():
            if ident not in enrolled:
                db.execute("DELETE FROM capacity_forecasts WHERE id=?",(ident,))

def capacity_snapshot(database,now=None):
    now=time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='capacity_forecasts'").fetchone():
            return []
        rows=db.execute("SELECT id,kind,observed,result FROM capacity_forecasts ORDER BY id LIMIT 20").fetchall()
    return [{"id":i,"kind":k,"observed":t,"forecast":json.loads(raw) if -5<=now-t<=1800 else {"status":"stale","authority":"none"}} for i,k,t,raw in rows]

def capacity_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_CAPACITY_ENABLED")=="1":
                capacity_collect(DB,json.loads(os.environ.get("INFRAOPS_CAPACITY_ENROLLMENT","[]")))
        except Exception as exc:
            print("Capacity worker:",type(exc).__name__,flush=True)
        time.sleep(900)
