"""Advisory identity evidence for existing physical claims; never grants writes.

Capture must precede dispatch. Legacy claims are not retroactively trusted.
The caller owns the transaction; this module never commits or clears claims.
"""
import json
import math
import re
from .mikrotik_trusted_enrollment import validate, review, contract

TABLES={"poe":"poe_execution_claims","port":"port_execution_claims"}


def capture(db, kind, dispatch, entries, observation, now):
    if kind not in TABLES or not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
        raise ValueError("Invalid dispatch")
    if not db.in_transaction:
        raise ValueError("Caller transaction required")
    if not isinstance(observation,dict) or type(now) not in (int,float) or not math.isfinite(now):
        raise ValueError("Invalid observation")
    device,port=observation.get("device"),observation.get("port")
    rows=validate(entries)
    result=review(rows,device,port,observation,now=now)
    if result["status"]!="OBSERVATION_MATCHED":
        raise ValueError("Identity evidence rejected")
    row=next(r for r in rows if r["device"]==device and r["port"]==port)
    claim=db.execute("SELECT device,port,created,state FROM "+TABLES[kind]+" WHERE dispatch=?",(dispatch,)).fetchall()
    if len(claim)!=1 or claim[0][0:2]!=(device.lower(),port.lower()) or claim[0][3]!="claimed":
        raise ValueError("Matching pending claim required")
    created=claim[0][2]
    if type(created) not in (int,float) or not math.isfinite(created) or not 0<=now-created<=30:
        raise ValueError("Claim not fresh")
    if observation.get("disabled") is not False:
        raise ValueError("Unexpected baseline")
    baseline={"disabled":False}
    if kind=="poe":
        if observation.get("poe_out")!="auto-on":
            raise ValueError("Unexpected PoE baseline")
        baseline["poe_out"]="auto-on"
    db.execute("""CREATE TABLE IF NOT EXISTS physical_identity_evidence (
        dispatch TEXT PRIMARY KEY NOT NULL, kind TEXT NOT NULL,
        contract_sha256 TEXT NOT NULL, enrollment TEXT NOT NULL,
        baseline TEXT NOT NULL, observed REAL NOT NULL, captured REAL NOT NULL
    )""")
    db.execute("INSERT INTO physical_identity_evidence VALUES (?,?,?,?,?,?,?)",
        (dispatch,kind,contract(row),json.dumps(row,sort_keys=True),
         json.dumps(baseline,sort_keys=True),observation["observed"],now))


def inspect(db,kind,dispatch):
    result={"status":"UNVERIFIED","write_authorized":False,"quarantine_release":False}
    try:
        if kind not in TABLES or not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
            return result
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='physical_identity_evidence'").fetchone():
            return result
        rows=db.execute("SELECT kind,contract_sha256,enrollment,baseline,observed,captured FROM physical_identity_evidence WHERE dispatch=?",(dispatch,)).fetchall()
        if len(rows)!=1:
            return result
        stored_kind,digest,raw,baseline,observed,captured=rows[0]
        if stored_kind!=kind or not isinstance(raw,str) or len(raw)>8192:
            return result
        enrollment=validate([json.loads(raw)])[0]
        if contract(enrollment)!=digest:
            return result
        expected={"disabled":False}
        if kind=="poe":
            expected["poe_out"]="auto-on"
        if json.loads(baseline)!=expected:
            return result
        claims=db.execute("SELECT device,port,created FROM "+TABLES[kind]+" WHERE dispatch=?",(dispatch,)).fetchall()
        if len(claims)!=1 or claims[0][:2]!=(enrollment["device"].lower(),enrollment["port"].lower()):
            return result
        created=claims[0][2]
        if any(type(v) not in (float,int) or not math.isfinite(v) for v in (observed,captured,created)):
            return result
        if not 0<=captured-observed<=30 or not 0<=captured-created<=30:
            return result
        result.update(status="RECORDED_CLAIM",contract_sha256=digest,enrollment=enrollment,
                      baseline=expected,observed=observed,captured=captured)
    except Exception:
        pass
    return result
