"""Structured AI decision audit ledger without private chain-of-thought."""
import json
import re
import sqlite3
import time
from contextlib import closing

def decision_audit_schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS ai_decision_ledger(
        seq INTEGER PRIMARY KEY,incident TEXT,generation INTEGER,stage TEXT,model TEXT,model_version TEXT,
        prompt_template TEXT,evidence_refs TEXT,tools TEXT,rationale TEXT,confidence TEXT,
        policy TEXT,requested_ops TEXT,outcome TEXT,cost REAL,duration REAL,observed REAL)""")

def record_ai_decision(database,entry,now=None):
    now=time.time() if now is None else now
    if not isinstance(entry,dict):
        raise ValueError("Invalid decision audit entry")
    required=("incident","generation","stage","model","prompt_template","confidence","policy","outcome")
    if any(k not in entry for k in required):
        raise ValueError("Missing decision audit fields")
    incident,generation=entry["incident"],entry["generation"]
    if not isinstance(incident,str) or not 1<=len(incident)<=256 or type(generation) is not int or generation<1:
        raise ValueError("Invalid decision audit identity")
    if entry["stage"] not in ("analysis","resolution","verification","review","arbitration"):
        raise ValueError("Invalid decision stage")
    if not isinstance(entry["model"],str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",entry["model"]):
        raise ValueError("Invalid model identity")
    if not isinstance(entry["prompt_template"],str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}",entry["prompt_template"]):
        raise ValueError("Invalid prompt template version")
    if entry["confidence"] not in ("candidate","supported_candidate","operator_confirmed","none"):
        raise ValueError("Invalid confidence")
    rationale=str(entry.get("rationale") or "")[:500]
    evidence=json.dumps(entry.get("evidence_refs") or [],sort_keys=True,separators=(",",":"))
    tools=json.dumps(entry.get("tools") or [],sort_keys=True,separators=(",",":"))
    policy=json.dumps(entry.get("policy") or {},sort_keys=True,separators=(",",":"))
    requested=json.dumps(entry.get("requested_ops") or [],sort_keys=True,separators=(",",":"))
    if max(len(evidence),len(tools),len(policy),len(requested))>4000:
        raise ValueError("Decision audit payload too large")
    cost=entry.get("cost")
    duration=entry.get("duration")
    if cost is not None and (type(cost) not in (int,float) or cost<0):
        raise ValueError("Invalid decision cost")
    if duration is not None and (type(duration) not in (int,float) or duration<0):
        raise ValueError("Invalid decision duration")
    with closing(sqlite3.connect(database)) as db,db:
        decision_audit_schema(db)
        db.execute("""INSERT INTO ai_decision_ledger(incident,generation,stage,model,model_version,prompt_template,evidence_refs,tools,rationale,confidence,policy,requested_ops,outcome,cost,duration,observed)
            VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (incident,generation,entry["stage"],entry["model"],str(entry.get("model_version") or "")[:64],entry["prompt_template"],evidence,tools,rationale,entry["confidence"],policy,requested,str(entry["outcome"])[:128],cost,duration,now))
        db.execute("DELETE FROM ai_decision_ledger WHERE seq <= (SELECT COALESCE(MAX(seq),0)-10000 FROM ai_decision_ledger)")
    return {"status":"recorded","authority":"none"}

def decision_audit_snapshot(database,incident=None,limit=50):
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='ai_decision_ledger'").fetchone():
            return []
        if incident is None:
            rows=db.execute("SELECT incident,generation,stage,model,prompt_template,confidence,outcome,cost,duration,observed FROM ai_decision_ledger ORDER BY seq DESC LIMIT ?",(limit,)).fetchall()
        else:
            rows=db.execute("SELECT incident,generation,stage,model,prompt_template,confidence,outcome,cost,duration,observed FROM ai_decision_ledger WHERE incident=? ORDER BY seq DESC LIMIT ?",(incident,limit)).fetchall()
    return [{"incident":i,"generation":g,"stage":s,"model":m,"prompt_template":p,"confidence":c,"outcome":o,"cost":cost,"duration":dur,"observed":t,"authority":"none"} for i,g,s,m,p,c,o,cost,dur,t in rows]
