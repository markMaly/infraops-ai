"""Independent application health from enrolled Prometheus blackbox probes.
Never infer health from the service's own process or scrape availability.
"""
import json
import math
import re
import urllib.request
import urllib.parse
import time

def application_health_enrollment(entries):
    if not isinstance(entries,list) or len(entries)>30:
        raise ValueError("Invalid application health enrollment")
    result={}
    probes=set()
    for entry in entries:
        if not isinstance(entry,dict) or set(entry)!={"device","probe"}:
            raise ValueError("Invalid application health target")
        d,p=entry["device"],entry["probe"]
        if not isinstance(d,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",d) or d in result or not isinstance(p,str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",p) or p in probes:
            raise ValueError("Invalid or duplicate application health identity")
        result[d]=p
        probes.add(p)
    return result

def application_probe_sample(probe):
    if not isinstance(probe,str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",probe):
        raise ValueError("Invalid probe")
    selector='probe_success{job="infraops-application",instance='+json.dumps(probe)+'}'
    query='label_replace('+selector+',"infraops_sample","value","job",".*") or label_replace(timestamp('+selector+'),"infraops_sample","timestamp","job",".*")'
    class NoAppRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs):
            return None
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoAppRedirect())
    req=urllib.request.Request("http://prometheus:9090/api/v1/query?"+urllib.parse.urlencode({"query":query,"timeout":"5s"}))
    with opener.open(req,timeout=8) as response:
        raw=response.read(65537)
    if len(raw)>65536:
        raise ValueError("Probe response limit")
    data=json.loads(raw)
    if data.get("status")!="success" or data.get("data",{}).get("resultType")!="vector":
        raise ValueError("Probe unavailable")
    rows=data["data"]["result"]
    if len(rows)!=2:
        raise ValueError("Expected unique probe")
    values={}
    evaluation_time=None
    for row in rows:
        metric=row["metric"]
        if metric.get("job")!="infraops-application" or metric.get("instance")!=probe:
            raise ValueError("Probe identity mismatch")
        kind=metric.get("infraops_sample")
        if kind not in ("value","timestamp") or kind in values:
            raise ValueError("Invalid probe evidence identity")
        labels={k:v for k,v in metric.items() if k not in ("infraops_sample","__name__")}
        if values and labels!=series_labels:
            raise ValueError("Probe evidence series mismatch")
        series_labels=labels
        sample=row["value"]
        if not isinstance(sample,list) or len(sample)!=2 or type(sample[0]) not in (int,float) or not math.isfinite(sample[0]):
            raise ValueError("Invalid probe evaluation timestamp")
        if evaluation_time is not None and sample[0]!=evaluation_time:
            raise ValueError("Probe evidence evaluation mismatch")
        evaluation_time=sample[0]
        values[kind]=float(sample[1])
        if not math.isfinite(values[kind]):
            raise ValueError("Non-finite probe evidence")
    if set(values)!={"value","timestamp"}:
        raise ValueError("Probe evidence missing")
    if values["timestamp"]>evaluation_time or values["timestamp"]<0:
        raise ValueError("Probe source timestamp outside evaluation")
    return values["value"],values["timestamp"]

def application_health(probe,after,now=None,reader=application_probe_sample):
    now=time.time() if now is None else now
    try:
        if any(type(x) not in (int,float) or not math.isfinite(x) for x in (after,now)) or after>now:
            return {"status":"unknown"}
        v,t=reader(probe)
        if type(v) not in (int,float) or v not in (0,1) or type(t) not in (int,float) or not math.isfinite(t) or not -5<=now-t<=120 or t<=after:
            return {"status":"unknown"}
        return {"status":"healthy" if v==1 else "unhealthy","sample_time":t}
    except Exception:
        return {"status":"unknown"}
