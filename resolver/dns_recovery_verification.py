"""Read-only assessment of post-recovery evidence. No reservation release."""
import math
import json
from .dns_failure_detection import classify
from .dns_configuration_review import review_configuration
from .dns_live_probe import dns_probe_enrollment


def review(enrollment,baseline,samples,*,started,now):
    report={"status":"UNVERIFIED","authority":"none","release_authorized":False,
            "provenance_verified":False}
    try:
        targets=dns_probe_enrollment(enrollment)
        if any(type(t) not in (int,float) or not math.isfinite(t) for t in (started,now)) or started<0 or started>=now:
            return report
        if not isinstance(samples,list) or not 3<=len(samples)<=12:
            return report
        previous_end=started
        first=None
        external_contract=None
        for sample in samples:
            if not isinstance(sample,dict) or set(sample)!={"internal","external","configuration","observed"}:
                return report
            end=sample["observed"]
            if type(end) not in (int,float) or not math.isfinite(end) or not previous_end<end<=now:
                return report
            if first is not None and not 5<=end-previous_end<=60:
                return report
            stamps=[]
            for scope in ("internal","external"):
                evidence=sample[scope]
                if not isinstance(evidence,dict) or set(evidence)!={"plain","encrypted","services","canary"}:
                    return report
                canary=dns_probe_enrollment(evidence["canary"])
                if any(next(t for t in targets if t["role"]==r["role"])["device"]!=r["device"] or next(t for t in targets if t["role"]==r["role"])["address"]!=r["address"] for r in canary):
                    return report
                if scope=="internal":
                    if sorted(canary,key=lambda r:r["role"])!=sorted(targets,key=lambda r:r["role"]):
                        return report
                    internal_name=canary[0]["name"]
                else:
                    if canary[0]["name"]==internal_name:
                        return report
                    # All cycles must verify the same external canary contract.
                    current_contract=tuple((r["role"],r["device"],r["address"],r["name"],r["expected_a"]) for r in sorted(canary,key=lambda r:r["role"]))
                    if external_contract is None:
                        external_contract=current_contract
                    elif current_contract!=external_contract:
                        return report
                diagnosis=classify(canary,evidence["plain"],evidence["encrypted"],evidence["services"],now=end)
                for role in ("dns1","dns2"):
                    member=diagnosis["members"][role]
                    if member["state"]!="HEALTHY" or member["process"]!="running":
                        return report
                    p=evidence["plain"][role]["transport_source_times"]
                    e=evidence["encrypted"][role]["protocols"]
                    stamps.extend([p["udp"],p["tcp"],e["doh"]["observed"],e["dot"]["observed"],evidence["services"][role]["observed"]])
            config=sample["configuration"]
            if review_configuration(targets,baseline,config,now=end)["status"]!="MATCHED":
                return report
            stamps.extend(config[role]["observed"] for role in ("dns1","dns2"))
            if any(type(t) not in (int,float) or not math.isfinite(t) or not previous_end<t<=end for t in stamps):
                return report
            if first is None:
                first=end
            previous_end=end
        if previous_end-first<10 or now-previous_end>30:
            return report
        report.update(status="CONSISTENT_UNAUTHENTICATED",samples=len(samples))
    except (ValueError,TypeError,KeyError,StopIteration):
        pass
    return report


def record(db,role,dispatch,token,enrollment,baseline,samples,*,started,now):
    from .dns_recovery_fencing import owns
    if not db.in_transaction or not owns(db,role,dispatch,token):
        return False
    if db.execute("SELECT started FROM dns_recovery_attempts WHERE dispatch=? AND role=?",(dispatch,role)).fetchall()!=[(started,)]:
        return False
    if review(enrollment,baseline,samples,started=started,now=now)["status"]!="CONSISTENT_UNAUTHENTICATED":
        return False
    raw=json.dumps({"enrollment":enrollment,"baseline":baseline,"samples":samples},sort_keys=True,allow_nan=False)
    if len(raw)>262144:
        return False
    db.execute("""CREATE TABLE IF NOT EXISTS dns_recovery_verification (
        dispatch TEXT PRIMARY KEY NOT NULL,role TEXT NOT NULL,token INTEGER NOT NULL,
        started REAL NOT NULL,verified_at REAL NOT NULL,evidence TEXT NOT NULL)""")
    db.execute("INSERT INTO dns_recovery_verification VALUES (?,?,?,?,?,?)",(dispatch,role,token,started,now,raw))
    return True
