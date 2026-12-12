"""Advisory endpoint evidence review; no network writes or release authority.

Probe adapters must be independently trusted. Matching source identifiers alone
does not authenticate a probe or prove physical management independence.
"""
import math
import re

TOKEN=re.compile(r"[A-Za-z0-9_.-]{1,128}")
SHA=re.compile(r"[a-f0-9]{64}")


def review_endpoint(policy, samples, *, started, now):
    result={"status":"UNVERIFIED","endpoint_healthy":False,"authority":"none",
            "write_authorized":False,"provenance_verified":False}
    try:
        required={"endpoint","contract_sha256","router_source","probe_source","checks"}
        if not isinstance(policy,dict) or set(policy)!=required:
            return result
        for key in ("endpoint","router_source","probe_source"):
            if not isinstance(policy[key],str) or not TOKEN.fullmatch(policy[key]):
                return result
        if policy["router_source"].lower()==policy["probe_source"].lower():
            return result
        if not isinstance(policy["contract_sha256"],str) or not SHA.fullmatch(policy["contract_sha256"]):
            return result
        checks=policy["checks"]
        allowed={"icmp","tcp","http","https","dns","fdb","arp","lldp","poe","link"}
        if not isinstance(checks,list) or not checks or any(not isinstance(c,str) or c not in allowed for c in checks):
            return result
        if len(set(checks))!=len(checks) or not set(checks)&{"http","https","dns"} or not {"fdb","link"}<=set(checks):
            return result
        if any(type(v) not in (int,float) or not math.isfinite(v) for v in (started,now)) or started<0 or started>=now:
            return result
        if not isinstance(samples,list) or not 3<=len(samples)<=12:
            return result
        previous=started
        first=None
        unhealthy=False
        for sample in samples:
            if not isinstance(sample,dict) or set(sample)!={"endpoint","contract_sha256","router_source","probe_source","observed","checks"}:
                return result
            if any(sample.get(key)!=policy[key] for key in ("endpoint","contract_sha256","router_source","probe_source")):
                return result
            stamp=sample["observed"]
            if type(stamp) not in (int,float) or not math.isfinite(stamp) or not previous<stamp<=now:
                return result
            if first is None:
                # Bind the stabilization window to the actual repair, not an
                # unrelated healthy observation arbitrarily far in the future.
                if stamp-started>30:
                    return result
                first=stamp
            elif not 5<=stamp-previous<=30:
                return result
            previous=stamp
            values=sample["checks"]
            if not isinstance(values,dict) or set(values)!=set(checks) or any(type(v) is not bool for v in values.values()):
                return result
            unhealthy=unhealthy or not all(values.values())
        if now-previous>30 or previous-first<10:
            return result
        result.update(status="UNHEALTHY" if unhealthy else "OBSERVATION_MATCHED",
                      endpoint_healthy=not unhealthy,samples=len(samples))
    except (ValueError,TypeError,KeyError):
        pass
    return result
