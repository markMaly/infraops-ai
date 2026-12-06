"""Bounded incident-aligned gauge analysis. Normalized exporter contract only."""
import json
import math
import re
import statistics
import time
import urllib.request
import urllib.parse

CORRELATION_METRICS={
    "cpu_pressure":("infraops_cpu_used_percent",0,100,90,20,"cpu_pressure"),
    "memory_pressure":("infraops_memory_used_percent",0,100,90,15,"memory_pressure"),
    "storage_capacity":("infraops_storage_used_percent",0,100,90,10,"capacity_pressure"),
    "storage_io":("infraops_storage_io_busy_percent",0,100,90,25,"storage_io"),
    "link_failure":("infraops_network_loss_percent",0,100,20,15,"physical_link_failure"),
    "dns_failure":("infraops_dns_failure_percent",0,100,20,15,"dns_failure"),
}

def metric_correlation_enrollment(entries):
    if not isinstance(entries,dict) or len(entries)>100:
        raise ValueError("Invalid metric enrollment")
    result={}
    for instance,spec in entries.items():
        if not isinstance(instance,str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",instance) or not isinstance(spec,dict) or set(spec)!={"device","metrics"}:
            raise ValueError("Invalid metric binding")
        device,metrics=spec["device"],spec["metrics"]
        if not isinstance(device,str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}",device) or not isinstance(metrics,list) or not 1<=len(metrics)<=6 or any(not isinstance(m,str) or m not in CORRELATION_METRICS for m in metrics) or len(set(metrics))!=len(metrics):
            raise ValueError("Invalid metric selectors")
        result[instance]={"device":device,"metrics":list(metrics)}
    return result

def correlation_metric_read(device,kind,start,end):
    metric_correlation_enrollment({"target":{"device":device,"metrics":[kind]}})
    if not all(type(v) in (int,float) and math.isfinite(v) for v in (start,end)) or not 0<end-start<=2400:
        raise ValueError("Invalid metric window")
    # Return original scrape timestamps alongside each value: query_range evaluation
    # timestamps alone can hide a stale scrape repeated by Prometheus lookback.
    selector=CORRELATION_METRICS[kind][0]+'{job="infraops-correlation",device='+json.dumps(device)+'}'
    query='label_replace('+selector+',"infraops_sample","value","job",".*") or label_replace(timestamp('+selector+'),"infraops_sample","timestamp","job",".*")'
    class NoMetricRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs):
            return None
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoMetricRedirect())
    params={"query":query,"start":str(start),"end":str(end),"step":"30","timeout":"4s"}
    with opener.open("http://prometheus:9090/api/v1/query_range?"+urllib.parse.urlencode(params),timeout=6) as response:
        raw=response.read(65537)
    if len(raw)>65536:
        raise ValueError("Metric response limit")
    data=json.loads(raw)
    if data.get("status")!="success" or data.get("data",{}).get("resultType")!="matrix":
        raise ValueError("Metric range unavailable")
    series=data["data"]["result"]
    if not isinstance(series,list) or len(series)!=2:
        raise ValueError("Expected unique value and timestamp series")
    parts={}
    identities=[]
    for row in series:
        labels=dict(row["metric"])
        typ=labels.pop("infraops_sample")
        labels.pop("__name__",None)
        if labels.get("job")!="infraops-correlation" or labels.get("device")!=device or typ not in ("value","timestamp") or typ in parts:
            raise ValueError("Metric identity mismatch")
        identities.append(labels)
        values=row["values"]
        if not isinstance(values,list) or len(values)>81:
            raise ValueError("Metric sample limit")
        parsed={}
        for t,v in values:
            if type(t) not in (int,float) or not math.isfinite(t) or t in parsed or not start<=t<=end:
                raise ValueError("Invalid evaluation timestamp")
            parsed[t]=float(v)
        parts[typ]=parsed
    if identities[0]!=identities[1] or set(parts["value"])!=set(parts["timestamp"]):
        raise ValueError("Metric series mismatch")
    return [(t,parts["timestamp"][t],v) for t,v in sorted(parts["value"].items())]

def metric_window_projection(kind,samples,onset,now):
    if kind not in CORRELATION_METRICS:
        raise ValueError("Unknown metric")
    _,low,high,threshold,delta,hypothesis=CORRELATION_METRICS[kind]
    base={"category":kind,"hypothesis":hypothesis,"status":"insufficient_evidence","authority":"none"}
    if not all(type(v) in (int,float) and math.isfinite(v) for v in (onset,now)) or now<onset:
        return base
    if not isinstance(samples,list) or len(samples)>81:
        return base
    points={}
    for row in samples:
        if not isinstance(row,(tuple,list)) or len(row)!=3:
            return base
        evaluated,scrape,value=row
        if not all(type(v) in (int,float) and math.isfinite(v) for v in row) or not low<=value<=high or not 0<=evaluated-scrape<=60 or not onset-1800<=scrape<=min(now,onset+600) or not onset-1800<=evaluated<=min(now,onset+600):
            continue
        if scrape in points and points[scrape]!=value:
            return base
        points[scrape]=value
    windows=[[(t,v) for t,v in sorted(points.items()) if a<=t<b] for a,b in ((onset-1800,onset-600),(onset-600,onset),(onset,min(now,onset+600)+.0001))]
    baseline,before,after=windows
    def covered(rows,minimum,span,max_gap):
        return len(rows)>=minimum and rows[-1][0]-rows[0][0]>=span and all(b[0]-a[0]<=max_gap for a,b in zip(rows,rows[1:]))
    if not covered(baseline,8,300,120) or not covered(before,4,120,120) or onset-before[-1][0]>90:
        return base
    med=statistics.median(v for _,v in baseline)
    def sustained(rows):
        if not covered(rows,4,120,120):
            return False
        return sum(v>=threshold and v-med>=delta for _,v in rows)/len(rows)>=.75
    pre=sustained(before)
    post=sustained(after)
    post_complete=(now>=onset+600 and covered(after,4,480,120) and after[0][0]-onset<=90 and onset+600-after[-1][0]<=90)
    status="pre_onset_anomaly" if pre else "post_onset_anomaly" if post else "no_sustained_anomaly" if post_complete else "insufficient_evidence"
    return {**base,"status":status,"baseline_median":round(med,2),"pre_median":round(statistics.median(v for _,v in before),2),"baseline_samples":len(baseline),"pre_samples":len(before),"post_samples":len(after),"post_window_complete":post_complete,"post_anomaly":post if post or post_complete else None}

def incident_metric_evidence(instance,enrollment,onset,now=None,reader=correlation_metric_read):
    now=time.time() if now is None else now
    if type(onset) not in (int,float) or not math.isfinite(onset) or not now-1800<=onset<=now:
        return {"status":"outside_window","metrics":[],"authority":"none"}
    spec=metric_correlation_enrollment(enrollment).get(instance)
    if not spec:
        return {"status":"not_enrolled","metrics":[],"authority":"none"}
    rows=[]
    for kind in spec["metrics"]:
        try:
            rows.append(metric_window_projection(kind,reader(spec["device"],kind,onset-1800,min(now,onset+600)),onset,now))
        except Exception:
            rows.append({"category":kind,"status":"unavailable","authority":"none"})
    return {"status":"observed","metrics":rows,"authority":"none"}
