"""Select fresh, relevant monitoring projections for an incident, not global dumps."""
import json
import re
import sqlite3
from contextlib import closing

MONITOR_SOURCES={
    "wan":("wan_health","id","observed","result",180),
    "nas":("nas_health_latest","device","observed","result",300),
    "fibaro":("fibaro_health_latest","device","observed","result",600),
    "capacity":("capacity_forecasts","id","observed","result",1800),
    "recovery":("recovery_readiness","device","observed","result",1800),
}
MONITOR_STATES=frozenset(("healthy","path_unreachable","partial_connectivity","dns_failure_suspected","dns_evidence_missing","intentionally_inactive","unknown","observed_normal","capacity_warning","health_warning","api_reachable","unavailable","reported_reachable","reported_unreachable","disabled","not_observed","threshold_exceeded","projected_threshold","stable_or_uncertain","insufficient_evidence","insufficient_copies","freshness_unknown","stale_backup","metadata_ready_restore_unverified"))

def incident_monitoring_evidence(database,instance,enrollment,now):
    if not isinstance(instance,str) or not isinstance(enrollment,dict):
        return []
    bindings=enrollment.get(instance,[])
    if not isinstance(bindings,list) or len(bindings)>10:
        return []
    output=[]
    with closing(sqlite3.connect(database)) as db:
        tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for binding in bindings:
            if not isinstance(binding,dict) or set(binding)!={"source","target"}:
                continue
            source,target=binding["source"],binding["target"]
            if not isinstance(source,str) or source not in MONITOR_SOURCES or not isinstance(target,str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",target):
                continue
            table,key,stamp,raw,age=MONITOR_SOURCES[source]
            if table not in tables:
                continue
            rows=db.execute("SELECT "+stamp+","+raw+" FROM "+table+" WHERE "+key+"=? AND "+stamp+" BETWEEN ? AND ? ORDER BY "+stamp+" DESC LIMIT 20",(target,now-age,now+5)).fetchall()
            for observed,payload in rows:
                try:
                    value=json.loads(payload)
                    if not isinstance(value,dict):
                        continue
                    sample=value.get("sample_time")
                    if source=="nas" and (type(sample) not in (int,float) or not -5<=now-sample<=300):
                        continue
                    status=value.get("controller") if source=="fibaro" else value.get("status")
                    if not isinstance(status,str) or status not in MONITOR_STATES:
                        continue
                    row={"source":source,"target":target,"status":status,"observed":observed,"authority":"none"}
                    for field in ("value","current","eta_hours","threshold","reachable_probes","fresh_probes","dns_success","valid_exports"):
                        v=value.get(field)
                        if type(v) in (int,float) and -1e9<=v<=1e9:
                            row[field]=v
                    if source=="fibaro":
                        resources=value.get("resources",[])
                        row["unreachable_count"]=sum(isinstance(r,dict) and r.get("status")=="reported_unreachable" for r in resources[:100]) if isinstance(resources,list) else 0
                    output.append(row)
                except (ValueError,TypeError,AttributeError):
                    continue
                if len(output)>=30:
                    return output
    return output
