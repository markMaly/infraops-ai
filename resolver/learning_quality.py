"""Conservative local learning quality. Historical data is not authorization."""
import json
import hashlib
import math
import sqlite3
import time
from contextlib import closing

def learning_quality(database,fingerprint,now=None):
    now=time.time() if now is None else now
    result={"verified":0,"failed_or_ambiguous":0,"spontaneous":0,"unclassified":0,"recent_conflict":False,"truncated":False,"allow_fast_path":False,"authority":"none"}
    with closing(sqlite3.connect(database)) as db:
        rows=db.execute("""SELECT o.incident,o.generation,o.outcome,o.operation,o.attempts,o.created,e.outcome
          FROM resolver_outcomes o LEFT JOIN resolver_episodes e ON e.incident=o.incident AND e.generation=o.generation
          WHERE o.fingerprint=? AND o.created BETWEEN ? AND ? ORDER BY o.created DESC LIMIT 201""",(fingerprint,now-90*86400,now)).fetchall()
    result["truncated"]=len(rows)>200
    episodes={}
    for row in rows[:200]:
        episodes.setdefault(row[:2],[]).append(row)
    for group in episodes.values():
        failure=any(r[2]=="escalated" or r[6] in ("escalated","superseded") for r in group)
        operations={r[3] for r in group if r[3]}
        positive=[r for r in group if r[2]=="verified_repair" and r[3] and type(r[4]) is int and r[4]==1 and r[6]=="resolved"]
        spontaneous=any(r[2]=="observed_recovery" and r[3] is None for r in group)
        if failure or len(operations)>1 or (positive and spontaneous):
            result["failed_or_ambiguous"]+=1
            if max(r[5] for r in group)>=now-7*86400:
                result["recent_conflict"]=True
        elif positive:
            result["verified"]+=1
        elif spontaneous and not operations:
            result["spontaneous"]+=1
        else:
            result["unclassified"]+=1
    result["allow_fast_path"]=bool(result["verified"]>=2 and not result["failed_or_ambiguous"] and not result["unclassified"] and not result["truncated"])
    return result

def learning_curated_outcomes(database):
    """One bounded record per terminal episode, with no free text or raw identifiers."""
    with closing(sqlite3.connect(database)) as db:
        rows=db.execute("""SELECT e.incident,e.generation,e.fingerprint,e.started,e.ended,e.outcome,o.outcome,o.operation,o.attempts
          FROM resolver_episodes e JOIN resolver_outcomes o ON o.incident=e.incident AND o.generation=e.generation AND o.fingerprint=e.fingerprint
          WHERE e.outcome IN ('resolved','escalated','superseded') AND e.ended IS NOT NULL
          ORDER BY e.ended DESC,e.incident,e.generation LIMIT 30001""").fetchall()
    if len(rows)>30000:
        # Never silently cut an episode and mislabel a partial set of outcomes.
        raise ValueError("Curated dataset exceeds bounded review limit")
    groups={}
    for r in rows:
        groups.setdefault(r[:2],[]).append(r)
    result=[]
    for group in groups.values():
        _,_,fp,started,ended,terminal=group[0][:6]
        if not isinstance(fp,str) or not all(type(v) in (float,int) and math.isfinite(v) for v in (started,ended)) or not 0<=ended-started<=30*86400:
            continue
        kinds={r[6] for r in group}
        ops={r[7] for r in group if r[7]}
        attempts=[r[8] for r in group if type(r[8]) is int and 0<=r[8]<=20]
        if len(attempts)!=len(group):
            continue
        if terminal!="resolved" or "escalated" in kinds or len(ops)>1 or {"verified_repair","observed_recovery"}<=kinds:
            label="negative_or_ambiguous"
        elif "verified_repair" in kinds and len(ops)==1:
            label="verified_repair_candidate"
        elif "observed_recovery" in kinds and not ops:
            label="spontaneous_recovery"
        else:
            label="unclassified"
        result.append({"schema_version":4,"record_type":"curated_episode","fingerprint_hash":hashlib.sha256(fp.encode()).hexdigest(),"label":label,"attempts":max(attempts),"recovery_seconds":round(ended-started,3),"requires_human_curation":True})
    return result

def learning_review_summary(database):
    rows=learning_curated_outcomes(database)
    counts={}
    for row in rows:
        counts[row["label"]]=counts.get(row["label"],0)+1
    return {"episodes":len(rows),"labels":counts,"training_ready":False,"requires_human_curation":True,"authority":"none"}
