"""Conservative exact-target history evaluation, never a source of write authority."""
import json
import math
import re
import sqlite3
import time
from contextlib import closing

def recovery_strategy(database,fingerprint,kind,device,now=None):
    if kind not in ("technitium","ubuntu","docker") or not isinstance(device,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}",device):
        raise ValueError("Invalid strategy target")
    now=time.time() if now is None else now
    result={"strategy":"diagnose_first","authority":"none","kind":kind,"device":device,"verified":0,"ambiguous":0,"unclassified":0,"spontaneous":0,"first_attempt_verified":0,"eligible_fast_path":False}
    with closing(sqlite3.connect(database)) as db:
        rows=db.execute("""
        SELECT o.incident,o.generation,o.outcome,o.attempts,o.operation,o.created,m.evidence
        FROM resolver_outcomes o LEFT JOIN resolver_memory m
        ON m.id=o.incident||':'||o.generation AND m.fingerprint=o.fingerprint AND m.runbook='service_start'
        WHERE o.fingerprint=? AND o.created BETWEEN ? AND ?
        ORDER BY o.created DESC LIMIT 100
        """,(fingerprint,now-90*86400,now)).fetchall()
    grouped={}
    for row in rows:
        key=row[:2]
        grouped.setdefault(key,[]).append(row)
    latest=None
    for group in grouped.values():
        classification="unclassified"
        if any(row[2]=="escalated" for row in group) or (any(row[2]=="observed_recovery" for row in group) and any(row[2]=="verified_repair" for row in group)):
            classification="ambiguous"
        else:
            for _,_,outcome,attempts,operation,stamp,raw in group:
                if outcome=="observed_recovery" and not operation:
                    classification="spontaneous"
                if outcome!="verified_repair" or not operation or type(attempts) is not int or attempts<1 or not raw:
                    continue
                try:
                    proof=json.loads(raw)
                    if proof.get("runbook")!="service_start" or proof.get("device")!=device or proof.get("kind")!=kind or proof.get("operation")!=operation or proof.get("independent_health") is not True:
                        continue
                    if kind in ("ubuntu","docker") and (type(proof.get("sample_time")) not in (int,float) or not math.isfinite(proof["sample_time"]) or not 0<proof["sample_time"]<=stamp+5):
                        continue
                    classification="verified"
                    result["first_attempt_verified"]+=int(attempts==1)
                    break
                except (ValueError,TypeError,AttributeError):
                    continue
        result[classification]+=1
        if latest is None:
            latest=classification
    result["eligible_fast_path"]=bool(latest=="verified" and result["verified"]>=2 and result["verified"]==result["first_attempt_verified"] and not result["ambiguous"] and not result["unclassified"] and len(rows)<100)
    if result["eligible_fast_path"]:
        result["strategy"]="reuse_verified_runbook"
    elif result["ambiguous"]:
        result["strategy"]="diagnose_prior_failure"
    return result

def recovery_strategy_fast_path(decision,case,settings,upstream_candidates):
    return (decision.get("eligible_fast_path") is True
            and case.get("phase")=="diagnosing"
            and case.get("grafana")=="firing"
            and case.get("attempts")==0
            and not case.get("operation")
            and settings.get("auto_mode")=="full"
            and settings.get("emergency_stop") is False
            and not upstream_candidates
            and decision.get("failed_attempt_blocked") is not True)

def recovery_strategy_with_negatives(database,fingerprint,kind,device,operation,target_hash,enrollment_digest,now=None):
    """Consult contextual failed-attempt memory before offering fast-path reuse."""
    import importlib
    decision=recovery_strategy(database,fingerprint,kind,device,now)
    checker=globals().get("failed_attempt_blocks")
    if checker is None:
        try:
            checker=importlib.import_module("resolver.learning_quality").failed_attempt_blocks
        except Exception:
            checker=None
    blocked=False
    unknown=False
    lookup=globals().get("failed_attempt_lookup")
    if lookup is None:
        try:
            lookup=importlib.import_module("resolver.learning_quality").failed_attempt_lookup
        except Exception:
            lookup=None
    if callable(lookup):
        try:
            verdict=lookup(database,fingerprint,operation,target_hash,enrollment_digest,now)
            if not isinstance(verdict,dict) or verdict.get("state") in ("MEMORY_UNAVAILABLE","INSUFFICIENT_EVIDENCE"):
                unknown=True
            blocked=bool(verdict.get("blocked")) if isinstance(verdict,dict) else True
        except Exception:
            unknown=True
            blocked=True
    elif callable(checker):
        try:
            blocked=checker(database,fingerprint,operation,target_hash,enrollment_digest,now)
        except Exception:
            unknown=True
            blocked=True
    else:
        unknown=True
        blocked=True
    decision["failed_attempt_blocked"]=bool(blocked)
    decision["failed_attempt_unknown"]=bool(unknown)
    if blocked or unknown:
        decision["eligible_fast_path"]=False
        decision["strategy"]="diagnose_prior_failure"
        decision["negative_memory"]="contextual_failed_attempt" if blocked and not unknown else "unavailable_or_unknown"
    return decision
