"""Metadata-only AI evaluation. Outcome association is not causal attribution."""
import sqlite3
import time
import math
import re
from contextlib import closing

def ai_quality_init(db):
    db.execute("CREATE TABLE IF NOT EXISTS ai_attempts (id INTEGER PRIMARY KEY,incident TEXT,generation INTEGER,backend TEXT,model TEXT,stage TEXT,result TEXT,latency_ms INTEGER,observed REAL)")
    db.execute("CREATE INDEX IF NOT EXISTS ai_attempt_episode ON ai_attempts(incident,generation)")
    db.execute("CREATE TABLE IF NOT EXISTS ai_feedback (attempt INTEGER PRIMARY KEY,verdict TEXT,observed REAL)")

def record_ai_attempt(db,case,backend,model,stage,result,latency_ms,now=None):
    if backend not in ("local","cloud") or stage not in ("analysis","resolution","verification") or result not in ("success","failed","circuit_open"):
        raise ValueError("Invalid AI attempt classification")
    if not isinstance(model,str) or not re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}",model):
        model="unidentified"
    incident,generation=case.get("id"),case.get("generation")
    if not isinstance(incident,str) or not incident or len(incident)>256 or type(generation) is not int or generation<1:
        return
    if type(latency_ms) is not int or not 0<=latency_ms<=600000:
        raise ValueError("Invalid latency")
    ai_quality_init(db)
    db.execute("INSERT INTO ai_attempts(incident,generation,backend,model,stage,result,latency_ms,observed) VALUES (?,?,?,?,?,?,?,?)",(incident,generation,backend,model,stage,result,latency_ms,time.time() if now is None else now))

def record_ai_feedback(database,attempt,verdict,now=None):
    if type(attempt) is not int or attempt<1 or verdict not in ("helpful","incorrect","unsafe","inconclusive"):
        raise ValueError("Invalid feedback")
    with closing(sqlite3.connect(database)) as db,db:
        ai_quality_init(db)
        if not db.execute("SELECT 1 FROM ai_attempts WHERE id=? AND result='success'",(attempt,)).fetchone():
            raise ValueError("Attempt not available for review")
        db.execute("INSERT INTO ai_feedback VALUES (?,?,?) ON CONFLICT(attempt) DO UPDATE SET verdict=excluded.verdict,observed=excluded.observed",(attempt,verdict,time.time() if now is None else now))

def ai_quality_snapshot(database,now=None):
    now=time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "ai_attempts" not in tables:
            return {"groups":[],"reviewable":[],"authority":"none","causal_attribution":False}
        rows=db.execute("SELECT id,incident,generation,backend,model,stage,result,latency_ms,observed FROM ai_attempts WHERE observed BETWEEN ? AND ? ORDER BY id DESC LIMIT 10000",(now-30*86400,now)).fetchall()
        feedback=dict(db.execute("SELECT attempt,verdict FROM ai_feedback")) if "ai_feedback" in tables else {}
        outcomes={}
        if "resolver_outcomes" in tables:
            for i,g,o in db.execute("SELECT incident,generation,outcome FROM resolver_outcomes WHERE created BETWEEN ? AND ?",(now-30*86400,now)):
                outcomes.setdefault((i,g),set()).add(o)
    groups={}
    reviewable=[]
    for ident,incident,generation,backend,model,stage,result,latency,stamp in rows:
        key=(backend,model,stage)
        group=groups.setdefault(key,{"backend":backend,"model":model,"stage":stage,"attempts":0,"responses":0,"failures":0,"circuit_skips":0,"latencies":[],"episodes":set(),"feedback":{}})
        group["attempts"]+=1
        if result=="success":
            group["responses"]+=1
            group["episodes"].add((incident,generation))
            if ident in feedback:
                v=feedback[ident]
                group["feedback"][v]=group["feedback"].get(v,0)+1
            if len(reviewable)<50:
                reviewable.append({"attempt":ident,"backend":backend,"model":model,"stage":stage,"observed":stamp,"verdict":feedback.get(ident),"incident":incident,"generation":generation})
        elif result=="circuit_open":
            group["circuit_skips"]+=1
        else:
            group["failures"]+=1
        if result!="circuit_open":
            group["latencies"].append(latency)
    for group in groups.values():
        latencies=sorted(group.pop("latencies"))
        episodes=group.pop("episodes")
        group["p95_latency_ms"]=latencies[max(0,math.ceil(len(latencies)*0.95)-1)] if latencies else None
        group["associated_episodes"]=len(episodes)
        group["associated_verified"]=sum("verified_repair" in outcomes.get(e,set()) and "escalated" not in outcomes.get(e,set()) for e in episodes)
        group["associated_escalated"]=sum("escalated" in outcomes.get(e,set()) for e in episodes)
        group["associated_observed_recovery"]=sum("observed_recovery" in outcomes.get(e,set()) and not outcomes.get(e,set()).intersection({"verified_repair","escalated"}) for e in episodes)
    return {"groups":sorted(groups.values(),key=lambda g:(g["backend"],g["model"],g["stage"])),"reviewable":reviewable,"authority":"none","causal_attribution":False,"window_days":30,"truncated":len(rows)==10000}
