"""Isolated recovery verification evidence; never a production authorization."""
import json
from .mikrotik_identity_ledger import inspect
from .mikrotik_endpoint_verification import review_endpoint


def record_verification(db,kind,dispatch,policy,samples,*,started,now):
    if not db.in_transaction:
        raise ValueError("Caller transaction required")
    identity=inspect(db,kind,dispatch)
    if identity["status"]!="RECORDED_CLAIM":
        return False
    if not isinstance(policy,dict) or policy.get("endpoint")!=identity["enrollment"]["endpoint"] or policy.get("contract_sha256")!=identity["contract_sha256"]:
        return False
    if kind=="poe" and (not isinstance(policy.get("checks"),list) or "poe" not in policy["checks"]):
        return False
    table={"poe":"poe_execution_claims","port":"port_execution_claims"}[kind]
    if db.execute("SELECT state FROM "+table+" WHERE dispatch=?",(dispatch,)).fetchall()!=[("executing",)]:
        return False
    if not isinstance(started,(int,float)) or started<identity["captured"]:
        return False
    result=review_endpoint(policy,samples,started=started,now=now)
    if not result["endpoint_healthy"]:
        return False
    raw=json.dumps({"policy":policy,"samples":samples},sort_keys=True,allow_nan=False)
    if len(raw)>65536:
        return False
    db.execute("""CREATE TABLE IF NOT EXISTS physical_verification_evidence (
        dispatch TEXT PRIMARY KEY NOT NULL, kind TEXT NOT NULL,
        contract_sha256 TEXT NOT NULL, started REAL NOT NULL,
        verified_at REAL NOT NULL, evidence TEXT NOT NULL
    )""")
    db.execute("INSERT INTO physical_verification_evidence VALUES (?,?,?,?,?,?)",
        (dispatch,kind,identity["contract_sha256"],started,now,raw))
    return True
