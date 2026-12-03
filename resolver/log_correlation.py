"""Local bounded Loki evidence projection. Never persist or export raw log lines."""
import json
import math
import re
import hashlib
import time
import urllib.request
import urllib.parse

LOG_PATTERNS={
    "memory_pressure":r"\b(?:out of memory|oom[-_ ]kill(?:er|ed)?|oom_reaper)\b",
    "process_crash":r"\b(?:segfault|core dumped|crashloopbackoff|main process exited)\b",
    "storage_capacity":r"\b(?:no space left on device|enospc|disk full)\b",
    "storage_io":r"\b(?:i/o error|input/output error|uncorrectable error)\b",
    "dns_failure":r"\b(?:servfail|dns timeout|dns query timed out|failed to resolve)\b",
    "link_failure":r"\b(?:link down|carrier lost|lost carrier)\b",
    "tls_failure":r"\b(?:certificate has expired|certificate verify failed|tls handshake failed|x509: certificate)\b",
    "authentication_failure":r"\b(?:authentication failed|permission denied|access denied)\b",
}

def log_enrollment(entries):
    if not isinstance(entries,dict) or len(entries)>100:
        raise ValueError("Invalid log enrollment")
    result={}
    for instance,labels in entries.items():
        if not isinstance(instance,str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",instance) or not isinstance(labels,dict) or not 1<=len(labels)<=4 or not any(k in labels for k in ("host","instance","device")):
            raise ValueError("Missing exact log identity")
        if any(k not in ("host","instance","device","job","service","container") or not isinstance(v,str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",v) for k,v in labels.items()):
            raise ValueError("Invalid log label")
        result[instance]=dict(labels)
    return result

def loki_incident_query(labels,start,end):
    log_enrollment({"enrolled":labels})
    if not all(type(v) in (float,int) and math.isfinite(v) for v in (start,end)) or not 0<end-start<=1800:
        raise ValueError("Invalid bounded log window")
    selector="{"+",".join(k+"="+json.dumps(v) for k,v in sorted(labels.items()))+"}"
    query=selector+' |~ '+json.dumps("(?i)"+"|".join("(?:"+v+")" for v in LOG_PATTERNS.values()))
    class NoLogRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs):
            return None
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoLogRedirect())
    params={"query":query,"start":str(int(start*1e9)),"end":str(int(end*1e9)),"limit":"200","direction":"backward"}
    with opener.open("http://loki:3100/loki/api/v1/query_range?"+urllib.parse.urlencode(params),timeout=8) as response:
        raw=response.read(524289)
    if len(raw)>524288:
        raise ValueError("Loki response exceeds limit")
    data=json.loads(raw)
    if data.get("status")!="success" or data.get("data",{}).get("resultType")!="streams":
        raise ValueError("Loki streams unavailable")
    return data["data"]["result"]

def log_projection(streams,labels,start,end,onset):
    if not isinstance(streams,list) or len(streams)>200:
        raise ValueError("Invalid log streams")
    counts={}
    seen=set()
    total=0
    truncated=False
    for stream in streams:
        if not isinstance(stream,dict) or not isinstance(stream.get("stream"),dict) or any(stream["stream"].get(k)!=v for k,v in labels.items()):
            raise ValueError("Log stream identity mismatch")
        values=stream.get("values")
        if not isinstance(values,list):
            raise ValueError("Invalid log entries")
        for value in values:
            total+=1
            if total>200:
                truncated=True
                break
            if not isinstance(value,list) or len(value)!=2 or not isinstance(value[0],str) or not re.fullmatch(r"[0-9]{1,20}",value[0]) or not isinstance(value[1],str):
                continue
            stamp=int(value[0])/1e9
            if not start<=stamp<=end or len(value[1])>16384:
                continue
            # The digest remains transient and is never part of a stored record.
            marker=(value[0],hashlib.sha256(value[1].encode()).digest())
            if marker in seen:
                continue
            seen.add(marker)
            period="before_onset" if stamp<=onset else "after_onset"
            for category,pattern in LOG_PATTERNS.items():
                if re.search(pattern,value[1],re.I):
                    counts.setdefault(category,{"before_onset":0,"after_onset":0})[period]+=1
        if truncated:
            break
    return {"status":"observed","patterns":[{"category":k,**v} for k,v in sorted(counts.items())],"entries_examined":min(total,200),"possibly_truncated":truncated or total>=200,"authority":"none"}

def incident_log_evidence(instance,enrollment,onset,now=None,reader=loki_incident_query):
    now=time.time() if now is None else now
    if type(onset) not in (int,float) or not math.isfinite(onset) or not now-1800<=onset<=now:
        return {"status":"outside_window","authority":"none"}
    labels=log_enrollment(enrollment).get(instance)
    if not labels:
        return {"status":"not_enrolled","authority":"none"}
    start=max(0,onset-600)
    end=min(now,onset+600)
    if end<=start:
        return {"status":"outside_window","authority":"none"}
    try:
        return log_projection(reader(labels,start,end),labels,start,end,onset)
    except Exception:
        return {"status":"unavailable","authority":"none"}
