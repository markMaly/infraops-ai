"""Conservative Multi-WAN diagnostics from independently enrolled Prometheus probes."""
import math
import re
import time
import json
import sqlite3
from contextlib import closing

_WAN_FAMILIES=frozenset({"starlink","teltonika"})


def wan_enrollment(entries):
    if not isinstance(entries,list) or len(entries)>8:
        raise ValueError("Invalid WAN enrollment")
    result={}
    for entry in entries:
        if not isinstance(entry,dict):
            raise ValueError("Invalid WAN specification")
        allowed={"id","expected_active","probes","dns_probe","family","management_probe"}
        required={"id","expected_active","probes","dns_probe"}
        if not required.issubset(entry) or set(entry)-allowed:
            raise ValueError("Invalid WAN specification")
        ident,active,probes,dns=(entry[k] for k in ("id","expected_active","probes","dns_probe"))
        valid=lambda v:isinstance(v,str) and bool(re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",v))
        if not valid(ident) or ident in result or type(active) is not bool or not isinstance(probes,list) or len(probes)!=3 or not all(valid(v) for v in probes) or len(set(probes))!=3 or not valid(dns) or dns in probes:
            raise ValueError("Invalid WAN probe identity")
        family=entry.get("family")
        if family is not None and family not in _WAN_FAMILIES:
            raise ValueError("Invalid WAN family")
        management=entry.get("management_probe")
        if management is not None and not valid(management):
            raise ValueError("Invalid WAN management probe")
        if management is not None and (management in probes or management == dns):
            raise ValueError("Management probe must be distinct")
        result[ident]=dict(entry)
    used=[p for e in result.values() for p in [*e["probes"],e["dns_probe"],*([e["management_probe"]] if e.get("management_probe") else [])]]
    if len(used)!=len(set(used)):
        raise ValueError("Probe shared between WAN paths")
    return result

def wan_probe_sample(probe,now):
    import urllib.request
    import urllib.parse
    # Probe jobs must be provisioned outside this module with independently verified
    # egress routing; distinct probe IDs do not themselves prove path separation.
    selector='probe_success{job="infraops-wan",instance='+json.dumps(probe)+'}'
    query='label_replace('+selector+',"infraops_sample","value","job",".*") or label_replace(timestamp('+selector+'),"infraops_sample","timestamp","job",".*")'
    class NoWanRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs):
            return None
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoWanRedirect())
    request=urllib.request.Request("http://prometheus:9090/api/v1/query?"+urllib.parse.urlencode({"query":query,"timeout":"5s"}))
    with opener.open(request,timeout=8) as response:
        raw=response.read(65537)
    if len(raw)>65536:
        raise ValueError("WAN response limit")
    data=json.loads(raw)
    if data.get("status")!="success" or data.get("data",{}).get("resultType")!="vector":
        raise ValueError("WAN metric unavailable")
    rows=data["data"]["result"]
    if len(rows)!=2:
        raise ValueError("Expected unique value and timestamp")
    values={}
    for row in rows:
        metric=row["metric"]
        if metric.get("instance")!=probe or metric.get("job")!="infraops-wan":
            raise ValueError("Probe identity mismatch")
        kind=metric.get("infraops_sample")
        if kind not in ("value","timestamp") or kind in values:
            raise ValueError("Invalid probe evidence identity")
        labels={k:v for k,v in metric.items() if k not in ("infraops_sample","__name__")}
        if values and labels!=series_labels:
            raise ValueError("WAN evidence series mismatch")
        series_labels=labels
        values[kind]=float(row["value"][1])
    if set(values)!={"value","timestamp"}:
        raise ValueError("Missing probe evidence")
    return values["value"],values["timestamp"]

def classify_wan(spec,samples,now):
    base={"id":spec["id"],"authority":"none","automatic_failover":False}
    if not spec["expected_active"]:
        return {**base,"status":"intentionally_inactive"}
    def fresh(name):
        try:
            v,t=samples[name]
            return v if type(v) in (int,float) and v in (0,1) and type(t) in (int,float) and math.isfinite(t) and -5<=now-t<=120 else None
        except (KeyError,ValueError,TypeError):
            return None
    values=[fresh(p) for p in spec["probes"]]
    dns=fresh(spec["dns_probe"])
    if None in values:
        status="unknown"
    elif sum(values)==0:
        status="path_unreachable"
    elif sum(values)<3:
        status="partial_connectivity"
    elif dns==0:
        status="dns_failure_suspected"
    elif dns is None:
        status="dns_evidence_missing"
    else:
        status="healthy"
    return {**base,"status":status,"sample_times":{p:samples[p][1] for p in [*spec["probes"],spec["dns_probe"]] if fresh(p) is not None},"reachable_probes":sum(v==1 for v in values),"fresh_probes":sum(v is not None for v in values),"dns_success":dns}

def wan_collect(database,enrollment,reader=wan_probe_sample,now=None):
    now=time.time() if now is None else now
    specs=wan_enrollment(enrollment)
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("CREATE TABLE IF NOT EXISTS wan_health (id TEXT PRIMARY KEY,observed REAL,result TEXT,consecutive INTEGER)")
    for ident,spec in specs.items():
        samples={}
        if spec["expected_active"]:
            for probe in [*spec["probes"],spec["dns_probe"]]:
                try:
                    samples[probe]=reader(probe,now)
                except Exception:
                    pass
        result=classify_wan(spec,samples,now)
        with closing(sqlite3.connect(database)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            previous=db.execute("SELECT observed,result,consecutive FROM wan_health WHERE id=?",(ident,)).fetchone()
            if previous and previous[0]>=now:
                continue
            # A newer collector timestamp does not make an older source sample new.
            if previous:
                old_times=json.loads(previous[1]).get("sample_times",{})
                new_times=result.get("sample_times",{})
                if any(p in old_times and stamp<old_times[p] for p,stamp in new_times.items()):
                    continue
            consecutive=1
            if previous and now-previous[0]<=180 and json.loads(previous[1])["status"]==result["status"]:
                old=json.loads(previous[1]).get("sample_times",{})
                new=result.get("sample_times",{})
                required=spec["probes"]+([spec["dns_probe"]] if result["status"]=="dns_failure_suspected" else [])
                if all(p in old and p in new and new[p]>old[p] for p in required):
                    consecutive=previous[2]+1
                elif all(p in old and p in new and new[p]>=old[p] for p in required):
                    consecutive=previous[2]
                    # Preserve the last counted sample vector until every probe advances.
                    result["sample_times"]=old
            result["consecutive_observations"]=consecutive
            result["persistent_warning"]=result["status"] in ("path_unreachable","partial_connectivity","dns_failure_suspected") and consecutive>=3
            db.execute("INSERT OR REPLACE INTO wan_health VALUES (?,?,?,?)",(ident,now,json.dumps(result),consecutive))
    with closing(sqlite3.connect(database)) as db,db:
        for (ident,) in db.execute("SELECT id FROM wan_health").fetchall():
            if ident not in specs:
                db.execute("DELETE FROM wan_health WHERE id=? AND observed<=?",(ident,now))

def wan_snapshot(database,now=None):
    now=time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='wan_health'").fetchone():
            return []
        rows=db.execute("SELECT id,observed,result FROM wan_health ORDER BY id LIMIT 8").fetchall()
    result=[]
    for ident,stamp,raw in rows:
        value=json.loads(raw)
        times=value.get("sample_times",{})
        if not -5<=now-stamp<=180 or (value.get("status") not in ("intentionally_inactive","unknown") and (not times or any(type(t) not in (int,float) or not -5<=now-t<=120 for t in times.values()))):
            value={"status":"stale","authority":"none","automatic_failover":False}
        result.append({"id":ident,"observed":stamp,**value})
    return result

def wan_health_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_WAN_HEALTH_ENABLED")=="1":
                wan_collect(DB,json.loads(os.environ.get("INFRAOPS_WAN_ENROLLMENT","[]")))
        except Exception as exc:
            print("WAN health:",type(exc).__name__,flush=True)
        time.sleep(60)
