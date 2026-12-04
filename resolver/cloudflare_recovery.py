"""Tunnel diagnosis from enrolled Cloudflare API and distinct independent probes.
No DNS writes or tunnel configuration changes. A healthy tunnel is not proof of
working origin, DNS, TLS or client access.
"""
import math
import re

def cloudflare_recovery_enrollment(entries):
    if not isinstance(entries,list) or len(entries)>12:
        raise ValueError("Invalid tunnel enrollment")
    result={}
    tunnels=set()
    probes=set()
    fields=("origin_probe","dns_probe","tls_probe","public_probe")
    for e in entries:
        if not isinstance(e,dict) or set(e)!={"instance","tunnel_id",*fields}:
            raise ValueError("Invalid tunnel profile")
        if not isinstance(e["tunnel_id"],str) or not re.fullmatch(r"[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}",e["tunnel_id"]) or not all(isinstance(e[k],str) and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",e[k]) for k in ("instance",*fields)):
            raise ValueError("Invalid tunnel identity")
        current={e[k] for k in fields}
        if len(current)!=len(fields) or current&probes or e["instance"] in result or e["tunnel_id"] in tunnels:
            raise ValueError("Duplicate tunnel or probe identity")
        probes.update(current)
        tunnels.add(e["tunnel_id"])
        result[e["instance"]]=dict(e)
    return result

def cloudflare_recovery_diagnose(target,tunnel,probes,now):
    base={"authority":"none","automatic_write":False,"status":"unknown","recommendation":"collect_evidence"}
    def health(key):
        p=probes.get(target[key])
        if not isinstance(p,dict):
            return "unknown"
        t=p.get("sample_time")
        if type(t) not in (int,float) or not math.isfinite(t) or not -5<=now-t<=120:
            return "unknown"
        return p.get("status") if p.get("status") in ("healthy","unhealthy") else "unknown"
    origin,dns,tls,public=(health(k) for k in ("origin_probe","dns_probe","tls_probe","public_probe"))
    row=tunnel.get("result") if isinstance(tunnel,dict) and not tunnel.get("error") else None
    status=row.get("status") if isinstance(row,dict) and row.get("id")==target["tunnel_id"] else None
    if status not in ("healthy","degraded","down","inactive"):
        status="unknown"
    result={**base,"tunnel_status":status,"origin_status":origin,"dns_status":dns,"tls_status":tls,"public_status":public}
    if public=="healthy":
        return {**result,"status":"public_access_observed","recommendation":"observe"}
    if origin=="unhealthy":
        return {**result,"status":"origin_unhealthy","recommendation":"diagnose_origin_before_tunnel"}
    if origin!="healthy":
        return {**result,"status":"origin_unverified"}
    if dns=="unhealthy":
        return {**result,"status":"public_dns_failure","recommendation":"inspect_dns_without_modification"}
    if dns!="healthy":
        return {**result,"status":"dns_unverified"}
    if public!="unhealthy":
        return {**result,"status":"public_access_unverified"}
    if status=="down":
        return {**result,"status":"tunnel_recovery_review_candidate","recommendation":"verify_enrolled_cloudflared_process_and_maintenance_intent"}
    if status=="inactive":
        return {**result,"status":"tunnel_inactive","recommendation":"review_intended_tunnel_state"}
    if status=="degraded":
        return {**result,"status":"tunnel_degraded","recommendation":"inspect_connector_connectivity"}
    if status=="healthy" and tls=="unhealthy":
        return {**result,"status":"public_tls_failure","recommendation":"inspect_certificate_and_tls_policy"}
    if status=="healthy":
        return {**result,"status":"public_access_failed_tunnel_healthy","recommendation":"inspect_ingress_and_access_policy"}
    return result
