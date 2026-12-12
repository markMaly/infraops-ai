"""Isolated port-bounce execution candidate, deliberately not wired to live RPC.

Both PoE and port candidates must use the SAME trusted local database.
This is cooperative local serialization, not atomic RouterOS fencing.
"""
import math
import re
import sqlite3
import time
from contextlib import closing
from .mikrotik_physical_acceptance import port_bounce_command

from .mikrotik_identity_ledger import capture, inspect
from .mikrotik_verification_pipeline import record_verification
from copy import deepcopy
from .mikrotik_trusted_enrollment import validate, review

def port_candidate_execute(database,spec,dispatch,*,observe,admit,apply,verify,clock=time.time,enrollment=None,verification_policy=None,collect_verification=None):
    required={"device","interface","endpoint","identity","object_id","role","physical_acceptance","management_independent","expected_enabled","max_attempts","cooldown_seconds"}
    if not isinstance(spec,dict) or set(spec)!=required or spec["role"]!="access" or any(spec[k] is not True for k in ("physical_acceptance","management_independent","expected_enabled")):
        return "blocked"
    spec=dict(spec)
    strict_verification=verification_policy is not None or collect_verification is not None
    if strict_verification and (enrollment is None or not isinstance(verification_policy,dict) or not callable(collect_verification)):
        return "blocked"
    if not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
        return "blocked"
    if not all(isinstance(spec[k],str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",spec[k]) for k in ("device","interface","endpoint")) or type(spec["max_attempts"]) is not int or not 1<=spec["max_attempts"]<=3 or type(spec["cooldown_seconds"]) is not int or not 60<=spec["cooldown_seconds"]<=3600:
        return "blocked"
    identity_keys=("device","interface","endpoint","identity","object_id")
    try:
        command=port_bounce_command(spec["identity"],spec["interface"],spec["object_id"])
        now=clock()
        if type(now) not in (int,float) or not math.isfinite(now):
            return "blocked"
        device,port=spec["device"].lower(),spec["interface"].lower()
        enrolled=None if enrollment is None else validate(enrollment)
        policy=deepcopy(verification_policy) if strict_verification else None
        if strict_verification:
            from .mikrotik_trusted_enrollment import contract
            matches=[r for r in enrolled if r['device']==spec['device'] and r['port']==spec['interface']]
            if len(matches)!=1 or policy.get('contract_sha256')!=contract(matches[0]) or policy.get('endpoint')!=spec['endpoint']:
                return "blocked"
        identity_observation=None
        def matched(evidence):
            nonlocal identity_observation
            if enrolled is None:
                return True
            if not isinstance(evidence,dict):
                return False
            identity_observation=dict(evidence,device=evidence.get("device"),port=evidence.get("interface"))
            return review(enrolled,spec["device"],spec["interface"],identity_observation,now=clock())["identity_matched"]
        def preflight():
            evidence=observe(dict(spec))
            if not isinstance(evidence,dict):
                return False
            stamp=evidence.get("observed")
            return (type(stamp) in (int,float) and math.isfinite(stamp) and -5<=clock()-stamp<=30
                and all(evidence.get(k)==spec[k] for k in (*identity_keys,"role"))
                and evidence.get("protected") is False and evidence.get("management_independent") is True
                and evidence.get("endpoint_mapped") is True and evidence.get("disabled") is False
                and evidence.get("sustained_link_fault") is True and evidence.get("application_healthy") is False
                and evidence.get("cable_fault_suspected") is False and evidence.get("unused_unplugged") is False
                and evidence.get("poe_powered") is False and matched(evidence) and admit(dict(spec),dispatch) is True)
        if not preflight():
            return "blocked"
        with closing(sqlite3.connect(database)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            from .candidate_recovery_coordination import conflict
            if conflict(db,"port"):
                return "blocked"
            db.execute("CREATE TABLE IF NOT EXISTS port_execution_claims(dispatch TEXT PRIMARY KEY,device TEXT,port TEXT,created REAL,state TEXT)")
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='poe_execution_claims'").fetchone() and db.execute("SELECT 1 FROM poe_execution_claims WHERE dispatch=? OR state IS NULL OR state NOT IN ('verified','blocked') OR (lower(device)=? AND lower(port)=? AND state='verified' AND created>?) LIMIT 1",(dispatch,device,port,now-spec["cooldown_seconds"])).fetchone():
                return "blocked"
            if db.execute("SELECT 1 FROM port_execution_claims WHERE dispatch=? OR state IS NULL OR state NOT IN ('verified','blocked') LIMIT 1",(dispatch,)).fetchone():
                return "blocked"
            count,last=db.execute("SELECT COUNT(*),MAX(created) FROM port_execution_claims WHERE lower(device)=? AND lower(port)=? AND state<>'blocked'",(device,port)).fetchone()
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='poe_execution_claims'").fetchone():
                other_count,other_last=db.execute("SELECT COUNT(*),MAX(created) FROM poe_execution_claims WHERE lower(device)=? AND lower(port)=? AND state<>'blocked'",(device,port)).fetchone()
                count+=other_count
                if other_last is not None:
                    last=other_last if last is None else max(last,other_last)
            if count>=spec["max_attempts"] or (last is not None and now-last<spec["cooldown_seconds"]):
                return "blocked"
            db.execute("INSERT INTO port_execution_claims VALUES (?,?,?,?,'claimed')",(dispatch,device,port,now))
            if enrolled is not None:
                capture(db,"port",dispatch,enrolled,identity_observation,clock())
    except Exception:
        return "blocked"
    outcome="uncertain"
    samples=None
    try:
        if not preflight():
            outcome="blocked"
        else:
            with closing(sqlite3.connect(database)) as db,db:
                db.execute("BEGIN IMMEDIATE")
                if enrolled is not None:
                    stored=inspect(db,"port",dispatch)
                    fresh=review(enrolled,spec["device"],spec["interface"],identity_observation,now=clock())
                    if stored["status"]!="RECORDED_CLAIM" or stored.get("contract_sha256")!=fresh.get("contract_sha256"):
                        return "uncertain"
                if db.execute("UPDATE port_execution_claims SET state='executing' WHERE dispatch=? AND state='claimed'",(dispatch,)).rowcount!=1:
                    return "uncertain"
            # Re-observe the target after the durable claim transition. The
            # earlier port identity and protection evidence may have changed.
            if not preflight():
                outcome="blocked"
            else:
                started=clock()
                if apply(dict(spec),command,dispatch) is True:
                    proof=verify(dict(spec),started)
                    if isinstance(proof,dict) and all(proof.get(k)==spec[k] for k in identity_keys) and proof.get("application_healthy") is True and proof.get("running") is True and proof.get("disabled") is False and type(proof.get("observed")) in (int,float) and math.isfinite(proof["observed"]) and started<proof["observed"]<=clock()+5 and -5<=clock()-proof["observed"]<=30:
                        if matched(proof):
                            if strict_verification:
                                samples=collect_verification(deepcopy(policy),started)
                            outcome="verified"
    except Exception:
        pass
    try:
        with closing(sqlite3.connect(database)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            if outcome=="verified" and strict_verification:
                if not record_verification(db,"port",dispatch,policy,samples,started=started,now=clock()):
                    outcome="uncertain"
            if db.execute("UPDATE port_execution_claims SET state=? WHERE dispatch=? AND state IN ('claimed','executing')",(outcome,dispatch)).rowcount!=1:
                raise ValueError("Claim changed during finalization")
    except Exception:
        return "uncertain"
    return outcome
