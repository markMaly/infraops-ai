"""Evaluate the enrolled Alloy runbook using independently verified outcomes.
No inferred command, cross-device transfer, or automatic authority.
"""
import sqlite3
import time
import json
import math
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
        episodes.setdefault(row[:2],[]).append(row)
    for group in sorted(episodes.values(),key=lambda g:max(x[5] for x in g),reverse=True):
        kinds={x[2] for x in group}
        operations={x[4] for x in group if x[4]}
        if 'escalated' in kinds or {'verified_repair','observed_recovery'}<=kinds or len(operations)>1:
            result['unsuccessful_or_ambiguous']+=1
            if latest is None:
                latest='unsuccessful_or_ambiguous'
            continue
        row=group[0]
        ident,generation,outcome,attempts,operation,stamp,raw,started=row
        classified="unclassified"
        if outcome=="verified_repair" and operation and type(attempts) is int and attempts>0 and raw:
            try:
                proof=json.loads(raw)
                sample=proof.get("sample")
                if proof.get("runbook")=="alloy_start" and proof.get("operation")==operation and proof.get("running") is True and isinstance(sample,list) and len(sample)>=2 and type(sample[0]) in (int,float) and sample[0]==1 and type(sample[1]) in (int,float) and math.isfinite(sample[1]) and 0<sample[1]<=stamp+5:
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
    result["eligible_fast_path"]=bool(latest=="verified" and result["verified"]>=2 and result["unsuccessful_or_ambiguous"]==0 and result["unclassified"]==0 and result["first_attempt_verified"]==result["verified"] and len(rows)<50)
    return result


def multi_runbook_recommendation(database,fingerprint,plan,contract_sha256,now=None):
    """Recommend exact previously verified plans; never grant write authority.

    Only explicitly version-bound, independently verified terminal episodes
    qualify. Old observations without a contract are not transferable.
    """
    import re
    result={"strategy":"diagnose_first","verified":0,"ambiguous":0,"authority":"none","automatic_replay":False}
    if not isinstance(plan,str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}",plan) or not isinstance(contract_sha256,str) or not re.fullmatch(r"[a-f0-9]{64}",contract_sha256):
        return result
    now=time.time() if now is None else now
    try:
        with closing(sqlite3.connect(database)) as db:
            # Dispatch history is the denominator, not only successful audit
            # collection. A missing audit, unresolved episode or duplicate
            # binding is adverse evidence rather than an omitted attempt.
            rows=db.execute("""SELECT a.audit,e.outcome,j.data,j.incident,e.generation,
                EXISTS(SELECT 1 FROM resolver_outcomes o WHERE o.incident=e.incident
                AND o.generation=e.generation AND o.outcome IN ('escalated','observed_recovery')),
                EXISTS(SELECT 1 FROM resolver_outcomes o WHERE o.incident=e.incident
                AND o.generation=e.generation AND o.fingerprint=e.fingerprint
                AND o.outcome='verified_repair' AND o.attempts=1
                AND o.operation=json_extract(j.data,'$.plan_id') AND o.created BETWEEN e.started AND e.ended),
                EXISTS(SELECT 1 FROM resolver_journal h WHERE h.incident=e.incident
                AND h.phase='multi_independent_health_verified'
                AND json_extract(h.data,'$.generation')=e.generation
                AND json_extract(h.data,'$.plan_id')=json_extract(j.data,'$.plan_id')
                AND json_extract(h.data,'$.contract_sha256')=json_extract(j.data,'$.contract_sha256')
                AND json_extract(h.data,'$.independent_health')=1
                AND json_extract(h.data,'$.audit_updated')=json_extract(a.audit,'$.updated'))
                FROM resolver_journal j JOIN resolver_episodes e
                ON e.incident=j.incident AND e.generation=json_extract(j.data,'$.generation')
                LEFT JOIN resolver_multi_audit a ON a.incident=e.incident
                AND a.generation=e.generation AND a.fingerprint=e.fingerprint
                AND a.plan_id=json_extract(j.data,'$.plan_id')
                WHERE j.phase='multi_repair_dispatch' AND e.fingerprint=?
                AND json_extract(j.data,'$.plan')=?
                AND COALESCE(e.ended,e.started) BETWEEN ? AND ?
                ORDER BY COALESCE(e.ended,e.started) DESC,j.seq DESC LIMIT 51""",(fingerprint,plan,now-90*86400,now)).fetchall()
        if len(rows)>50:
            return result
        seen=set()
        plans=set()
        for raw,outcome,binding,incident,generation,adverse,verified_outcome,independent_proof in rows:
            binding=json.loads(binding)
            identity=(incident,generation)
            plan_id=binding.get("plan_id")
            if identity in seen or not isinstance(plan_id,str) or not re.fullmatch(r"[a-f0-9]{64}",plan_id) or plan_id in plans:
                result["ambiguous"]+=1
                continue
            seen.add(identity)
            plans.add(plan_id)
            if binding.get("contract_sha256")!=contract_sha256 or not raw or adverse or not verified_outcome or not independent_proof:
                result["ambiguous"]+=1
                continue
            audit=json.loads(raw)
            if outcome=="resolved" and audit.get("plan_id")==plan_id and audit.get("state")=="verified" and audit.get("authority")=="none" and audit.get("automatic_replay") is False:
                result["verified"]+=1
            else:
                result["ambiguous"]+=1
        if result["verified"]>=2 and not result["ambiguous"]:
            result["strategy"]="recommend_verified_plan"
    except (sqlite3.Error,ValueError,TypeError,KeyError,AttributeError):
        return {"strategy":"diagnose_first","verified":0,"ambiguous":0,"authority":"none","automatic_replay":False}
    return result
