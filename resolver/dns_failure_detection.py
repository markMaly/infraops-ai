"""Advisory DNS diagnosis. A probe failure never authorizes service recovery."""
import math
from .dns_live_probe import dns_probe_enrollment


def classify(enrollment, plain, encrypted, services, *, now):
    result={"status":"UNVERIFIED","members":{},"authority":"none",
            "automatic_recovery":False,"write_authorized":False}
    try:
        targets=dns_probe_enrollment(enrollment)
        if type(now) not in (int,float) or not math.isfinite(now) or now<0:
            return result
        if not all(isinstance(v,dict) for v in (plain,encrypted,services)):
            return result
        def fresh(t):
            return type(t) in (int,float) and math.isfinite(t) and 0<=t<=now and now-t<=30
        def bound(obs,target):
            return isinstance(obs,dict) and obs.get("device")==target["device"] and obs.get("address")==target["address"]
        for target in targets:
            role=target["role"]
            p=plain.get(role)
            e=encrypted.get(role)
            s=services.get(role)
            checks={k:"unknown" for k in ("udp","tcp","doh","dot")}
            if bound(p,target):
                times=p.get("transport_source_times",{})
                values=p.get("dns_transports",{})
                if isinstance(times,dict) and isinstance(values,dict):
                    for key in ("udp","tcp"):
                        if fresh(times.get(key)) and type(values.get(key)) is bool:
                            checks[key]="healthy" if values[key] else "query_failed"
                    # Do not combine separate probe cycles into a healthy pair.
                    if all(checks[k]!="unknown" for k in ("udp","tcp")) and abs(times["udp"]-times["tcp"])>15:
                        checks["udp"]=checks["tcp"]="unknown"
            if bound(e,target) and isinstance(e.get("protocols"),dict):
                for key in ("doh","dot"):
                    v=e["protocols"].get(key)
                    if isinstance(v,dict) and fresh(v.get("observed")):
                        status=v.get("status")
                        if status=="healthy" and v.get("healthy") is True:
                            checks[key]=status
                        elif status in ("certificate_invalid","answer_mismatch","nxdomain","servfail","refused","http_error","invalid_response") and v.get("healthy") is False:
                            checks[key]=status
                        elif status in ("timeout","unavailable") and v.get("healthy") is None:
                            checks[key]=status
            process="unknown"
            if bound(s,target) and fresh(s.get("observed")) and s.get("process") in ("running","stopped"):
                process=s["process"]
            values=list(checks.values())
            classic=values[:2]
            if process=="stopped" and "healthy" in values:
                state="CONFLICTING_EVIDENCE"
            elif process=="stopped" and all(v=="query_failed" for v in classic):
                state="STOPPED_SERVICE_SUSPECTED"
            elif all(v=="healthy" for v in values):
                state="HEALTHY"
            elif all(v=="healthy" for v in classic):
                state="ENCRYPTED_DNS_DEGRADED" if any(v not in ("healthy","unknown") for v in values[2:]) else "CLASSIC_DNS_HEALTHY"
            elif "healthy" in values:
                state="PARTIAL_DNS_FAILURE" if any(v not in ("healthy","unknown") for v in values) else "INCOMPLETE_EVIDENCE"
            elif all(v=="query_failed" for v in classic):
                state="CLASSIC_DNS_QUERY_FAILURE"
            else:
                state="INSUFFICIENT_EVIDENCE"
            findings=[]
            if "certificate_invalid" in values:
                findings.append("tls_certificate_validation_failed")
            if "servfail" in values:
                findings.append("resolver_or_upstream_failure_possible")
            if any(v in ("nxdomain","answer_mismatch") for v in values):
                findings.append("canary_or_zone_mismatch")
            result["members"][role]={"state":state,"checks":checks,"process":process,
                "findings":findings,"classic_healthy":all(v=="healthy" for v in classic) and process!="stopped"}
        healthy=[r for r,m in result["members"].items() if m["classic_healthy"]]
        result.update(status="CLASSIC_REDUNDANCY_HEALTHY" if len(healthy)==2 else
                      "CLASSIC_REDUNDANCY_DEGRADED" if healthy else "NO_VERIFIED_CLASSIC_DNS",
                      verified_classic_peers=healthy)
    except (ValueError,TypeError,KeyError):
        result["members"]={}
        result["status"]="UNVERIFIED"
    return result
