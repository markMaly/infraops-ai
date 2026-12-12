"""Read-only lab acceptance review. Never grants production authority."""
import json
import math
import re
from .mikrotik_identity_ledger import inspect
from .mikrotik_endpoint_verification import review_endpoint
from .executor_guard import physical_candidate_quarantine

TABLES={"poe":"poe_execution_claims","port":"port_execution_claims"}


def review_lab(db,kind,dispatch):
    report={"decision":"NO_GO","production_authorized":False,"lab_evidence":"UNVERIFIED",
            "device_local_fencing":"NOT_VERIFIED","transport_provenance":"NOT_VERIFIED",
            "interrupted_physical_restore":"NOT_VERIFIED","operator_acceptance":"NOT_VERIFIED",
            "quarantine_clear":False}
    try:
        if kind not in TABLES or not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
            return report
        identity=inspect(db,kind,dispatch)
        if identity["status"]!="RECORDED_CLAIM":
            return report
        claim=db.execute("SELECT state FROM "+TABLES[kind]+" WHERE dispatch=?",(dispatch,)).fetchall()
        if claim!=[("verified",)]:
            return report
        rows=db.execute("SELECT kind,contract_sha256,started,verified_at,evidence FROM physical_verification_evidence WHERE dispatch=?",(dispatch,)).fetchall()
        if len(rows)!=1:
            return report
        stored_kind,digest,started,finished,raw=rows[0]
        if stored_kind!=kind or digest!=identity["contract_sha256"] or not isinstance(raw,str) or len(raw)>65536:
            return report
        if any(type(t) not in (int,float) or not math.isfinite(t) for t in (started,finished)) or started<identity["captured"]:
            return report
        evidence=json.loads(raw)
        if not isinstance(evidence,dict) or set(evidence)!={"policy","samples"}:
            return report
        policy=evidence["policy"]
        if not isinstance(policy,dict) or policy.get("contract_sha256")!=digest or policy.get("endpoint")!=identity["enrollment"]["endpoint"]:
            return report
        if kind=="poe" and (not isinstance(policy.get("checks"),list) or "poe" not in policy["checks"]):
            return report
        result=review_endpoint(policy,evidence["samples"],started=started,now=finished)
        if result["endpoint_healthy"] is not True:
            return report
        report.update(lab_evidence="CONSISTENT_UNAUTHENTICATED",
                      quarantine_clear=not physical_candidate_quarantine(db),
                      contract_sha256=digest,samples=result["samples"])
    except Exception:
        pass
    return report
