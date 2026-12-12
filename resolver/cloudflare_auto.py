"""Fixed cloudflared Docker recovery, using the existing audited executor start."""
import math
import re
def cloudflare_auto_enrollment(entries):
    if not isinstance(entries,list) or len(entries)>1:
        raise ValueError("At most one local cloudflared container")
    result={}
    for e in entries:
        if not isinstance(e,dict) or set(e)!={"instance","tunnel_id","service","expected_enabled"} or e["service"]!="cloudflared" or e["expected_enabled"] is not True:
            raise ValueError("Invalid connector enrollment")
        if not isinstance(e["instance"],str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",e["instance"]) or not isinstance(e["tunnel_id"],str) or not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}",e["tunnel_id"]):
            raise ValueError("Invalid connector identity")
        result[e["instance"]]=dict(e)
    return result
def match_cloudflare_auto(labels,bindings,diagnostics):
    if labels.get("alertname")!="InfraOps Cloudflare tunnel unhealthy":
        return None
    target=bindings.get(labels.get("instance"))
    diag=diagnostics.get(labels.get("instance"))
    if not target or not diag or target["tunnel_id"]!=diag["tunnel_id"] or labels.get("tunnel_id")!=target["tunnel_id"]:
        return None
    return {**diag,"service":"cloudflared"}
def cloudflare_auto_observe(target,rpc,probe,after,now=None):
    import time
    clock=time.time if now is None else lambda:now
    now=clock()
    base={"status":"unknown"}
    if type(after) not in (int,float) or not math.isfinite(after) or after>now or type(now) not in (int,float) or not math.isfinite(now):
        return base
    try:
        state=rpc({"_ui":"docker_service_status","service":"cloudflared"})
        if not isinstance(state,dict) or state.get("service")!="cloudflared" or not isinstance(state.get("id"),str) or not re.fullmatch(r"[a-f0-9]{64}",state["id"]):
            return base
        tunnel=rpc({"_ui":"cloudflare_diagnostics","operation":"tunnel","tunnel_id":target["tunnel_id"],"page":1})
        row=tunnel.get("result")
        if not isinstance(row,dict) or row.get("id")!=target["tunnel_id"] or tunnel.get("error"):
            return base
        keys=("origin_probe","dns_probe","tls_probe","public_probe")
        if len({target[k] for k in keys})!=4:
            return base
        checks={}
        for k in keys:
            sample=probe(target[k],after)
            t=sample.get("sample_time")
            if type(t) not in (int,float) or not math.isfinite(t) or t<=after or not -5<=now-t<=120 or sample.get("status") not in ("healthy","unhealthy"):
                return base
            checks[k]=sample
        # Re-evaluate freshness after the entire slow network read sequence.
        if any(not -5<=clock()-x["sample_time"]<=120 for x in checks.values()):
            return base
        if state.get("running") is True and state.get("status")=="running" and row.get("status")=="healthy" and all(x["status"]=="healthy" for x in checks.values()):
            return {"status":"healthy","id":state["id"],"sample_time":min(x["sample_time"] for x in checks.values())}
        if state.get("running") is False and state.get("status")=="exited" and row.get("status")=="down" and checks["origin_probe"]["status"]=="healthy" and checks["dns_probe"]["status"]=="healthy" and checks["public_probe"]["status"]=="unhealthy":
            return {"status":"repair_candidate","id":state["id"],"sample_time":min(x["sample_time"] for x in checks.values())}
        return base
    except Exception:
        return base
