"""Evaluate the enrolled Alloy runbook using independently verified outcomes.
No inferred command, cross-device transfer, or automatic authority.
"""
import sqlite3
import time
import json
from contextlib import closing

def runbook_performance(database,fingerprint,now=None):
    now=time.time() if now is None else now
    result={"runbook":"alloy_start","verified":0,"unsuccessful_or_ambiguous":0,"spontaneous":0,"unclassified":0,"first_attempt_verified":0,"mean_recovery_seconds":None,"eligible_fast_path":False}
    durations=[]
    latest=None
    with closing(sqlite3.connect(database)) as db:
        rows=db.execute("""
        SELECT o.incident,o.generation,o.outcome,o.attempts,o.operation,o.created,
               m.evidence,e.started
        FROM resolver_outcomes o
        LEFT JOIN resolver_memory m ON m.id=o.incident||':'||o.generation AND m.fingerprint=o.fingerprint AND m.runbook='alloy_start'
        LEFT JOIN resolver_episodes e ON e.incident=o.incident AND e.generation=o.generation
        WHERE o.fingerprint=? AND o.created BETWEEN ? AND ?
        ORDER BY o.created DESC LIMIT 50
        """,(fingerprint,now-90*86400,now)).fetchall()
    # Multiple outcomes for one episode count once. Escalation dominates positive proof.
    episodes={}
    for row in rows:
        key=row[:2]
        if key not in episodes or row[2]=="escalated":
            episodes[key]=row
    for row in sorted(episodes.values(),key=lambda x:x[5],reverse=True):
        ident,generation,outcome,attempts,operation,stamp,raw,started=row
        classified="unclassified"
        if outcome=="verified_repair" and operation and attempts>0 and raw:
            try:
                proof=json.loads(raw)
                sample=proof.get("sample")
                if proof.get("runbook")=="alloy_start" and proof.get("operation")==operation and proof.get("running") is True and isinstance(sample,list) and len(sample)>=2 and sample[0]==1:
                    classified="verified"
                    result["first_attempt_verified"]+=int(attempts==1)
                    if started is not None and 0<=stamp-started<=604800:
                        durations.append(stamp-started)
            except (ValueError,TypeError,AttributeError):
                pass
        elif outcome=="escalated":
            classified="unsuccessful_or_ambiguous"
        elif outcome=="observed_recovery" and not operation:
            classified="spontaneous"
        result[classified]+=1
        if latest is None:
            latest=classified
    total=result["verified"]+result["unsuccessful_or_ambiguous"]
    result["verified_fraction"]=round(result["verified"]/total,3) if total else None
    if durations:
        result["mean_recovery_seconds"]=round(sum(durations)/len(durations),1)
    result["eligible_fast_path"]=bool(latest=="verified" and result["verified"]>=2 and result["unsuccessful_or_ambiguous"]==0 and result["unclassified"]==0)
    return result
