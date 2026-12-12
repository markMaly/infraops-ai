"""Read-only Technitium configuration drift review.

Baseline approval and observation authenticity are external prerequisites.
Never infer a correct configuration from peer agreement or DNS availability.
Only field digests are retained; no credentials or configuration writes.
"""
import hashlib
import json
import math
import re
from .dns_live_probe import dns_probe_enrollment

FIELDS=("forwarders","dnssec","doh_enabled","dot_enabled","tls_certificate",
        "blocklists","cache_policy","resolver_settings","zones")
SHA=re.compile(r"[a-f0-9]{64}")


def field_digest(value):
    raw=json.dumps(value,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
    if len(raw)>1024*1024:
        raise ValueError("Configuration field exceeds limit")
    return hashlib.sha256(raw).hexdigest()


def valid_digests(values):
    return isinstance(values,dict) and set(values)==set(FIELDS) and all(
        isinstance(v,str) and SHA.fullmatch(v) for v in values.values())


def review_configuration(enrollment,baseline,observations,*,now):
    report={"status":"UNVERIFIED","members":{},"authority":"none",
            "write_authorized":False,"automatic_sync":False,
            "baseline_provenance_verified":False}
    try:
        targets=dns_probe_enrollment(enrollment)
        if type(now) not in (int,float) or not math.isfinite(now):
            return report
        if not isinstance(baseline,dict) or set(baseline)!={"dns1","dns2"} or not isinstance(observations,dict):
            return report
        def bound(row,target):
            return isinstance(row,dict) and row.get("device")==target["device"] and row.get("address")==target["address"]
        for target in targets:
            role=target["role"]
            approved=baseline[role]
            current=observations.get(role)
            member={"status":"UNVERIFIED","drift":[]}
            report["members"][role]=member
            if not bound(approved,target) or not valid_digests(approved.get("digests")):
                continue
            if not bound(current,target) or not valid_digests(current.get("digests")):
                continue
            stamp=current.get("observed")
            if type(stamp) not in (int,float) or not math.isfinite(stamp) or not 0<=now-stamp<=30:
                continue
            drift=[field for field in FIELDS if current["digests"][field]!=approved["digests"][field]]
            member.update(status="DRIFT" if drift else "MATCHED",drift=drift,
                baseline_sha256=field_digest(approved["digests"]),
                observed_sha256=field_digest(current["digests"]),
                rollback_candidate=bool(drift))
        states=[v["status"] for v in report["members"].values()]
        report["status"]="UNVERIFIED" if "UNVERIFIED" in states else "DRIFT" if "DRIFT" in states else "MATCHED"
    except (ValueError,TypeError,KeyError):
        report["status"]="UNVERIFIED"
    return report
