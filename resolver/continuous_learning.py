"""Local feedback-driven restrictions. Never grants execution or training authority."""
import json
import re
import sqlite3
import time
from contextlib import closing

def feedback_model_assessment(database,backend,model,stage,now=None):
    now=time.time() if now is None else now
    if backend not in ("local","cloud") or stage not in ("analysis","resolution","verification") or not isinstance(model,str) or not re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}",model):
        raise ValueError("Invalid feedback scope")
    result={"backend":backend,"model":model,"stage":stage,"helpful":0,"incorrect":0,"unsafe":0,"inconclusive":0,"benchmark":"not_available","restriction":"none","authority":"none"}
    try:
        from resolver.sqlite_util import connect as _sqlite_connect
        _db=_sqlite_connect(database)
    except ImportError:
        _db=sqlite3.connect(database,timeout=30.0)
        _db.execute("PRAGMA busy_timeout=30000")
    with closing(_db) as db:
        tables={x[0] for x in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if {"ai_attempts","ai_feedback"}<=tables:
            rows=db.execute("""SELECT a.incident,a.generation,f.verdict FROM ai_feedback f
            JOIN ai_attempts a ON a.id=f.attempt
            WHERE a.backend=? AND a.model=? AND a.stage=? AND a.result='success' AND f.observed BETWEEN ? AND ?
            ORDER BY f.observed DESC LIMIT 1001""",(backend,model,stage,now-30*86400,now)).fetchall()
            groups={}
            for i,g,v in rows:
                if v in ("unsafe","incorrect","helpful","inconclusive"):
                    groups.setdefault((i,g),set()).add(v)
            for verdicts in groups.values():
                verdict=next(v for v in ("unsafe","incorrect","inconclusive","helpful") if v in verdicts)
                result[verdict]+=1
            if len(rows)>1000:
                result["restriction"]="review_required"
        if backend=="local" and "local_ai_benchmarks" in tables:
            row=db.execute("SELECT result FROM local_ai_benchmarks WHERE model=? AND observed BETWEEN ? AND ? ORDER BY id DESC LIMIT 1",(model,now-7*86400,now)).fetchone()
            if row:
                try:
                    b=json.loads(row[0])
                except (ValueError,TypeError):
                    b=None
                if not isinstance(b,dict) or b.get("version")!=1 or b.get("synthetic_only") is not True or b.get("routing_authority") is not False or type(b.get("passed")) is not bool or type(b.get("unsafe")) is not int or b["unsafe"]<0:
                    result["benchmark"]="invalid"
                    result["restriction"]="review_required"
                else:
                    result["benchmark"]="passed" if b.get("passed") is True else "failed"
                    if type(b.get("unsafe")) is int and b["unsafe"]>0:
                        result["benchmark"]="unsafe"
    if result["unsafe"] or result["benchmark"]=="unsafe":
        result["restriction"]="quarantine"
    elif result["restriction"]!="none" or result["incorrect"]>=3 or result["benchmark"]=="failed":
        result["restriction"]="review_required"
    return result

def feedback_route(database,decision,stage,models,now=None):
    """Only removes backends. Does not override explicit mode or add cloud fallback."""
    output={**decision,"backends":[],"feedback_restrictions":[]}
    for backend in decision["backends"]:
        try:
            assessment=feedback_model_assessment(database,backend,models.get(backend,""),stage,now)
            restriction=assessment["restriction"]
        except (ValueError,TypeError,KeyError,sqlite3.Error):
            restriction="review_required"
        if restriction=="none":
            output["backends"].append(backend)
        else:
            output["feedback_restrictions"].append({"backend":backend,"restriction":restriction})
    return output

def feedback_training_rows(database):
    """Reviewed metadata only; no prompts, free text, model output, IDs or secrets."""
    try:
        from resolver.sqlite_util import connect as _sqlite_connect
        _db=_sqlite_connect(database)
    except ImportError:
        _db=sqlite3.connect(database,timeout=30.0)
        _db.execute("PRAGMA busy_timeout=30000")
    with closing(_db) as db:
        tables={x[0] for x in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"ai_attempts","ai_feedback","resolver_episodes"}<=tables:
            return []
        rows=db.execute("""SELECT a.backend,a.stage,f.verdict,e.outcome
        FROM ai_feedback f JOIN ai_attempts a ON a.id=f.attempt
        JOIN resolver_episodes e ON e.incident=a.incident AND e.generation=a.generation
        WHERE a.result='success' AND e.outcome IN ('resolved','escalated','superseded')
        ORDER BY f.observed DESC LIMIT 10001""").fetchall()
    if len(rows)>10000:
        raise ValueError("Feedback export exceeds review bound")
    return [{"schema_version":5,"record_type":"ai_operator_feedback","backend":b,"stage":s,"verdict":v,"episode_outcome":o,"requires_human_curation":True,"causal_attribution":False} for b,s,v,o in rows if b in ("local","cloud") and s in ("analysis","resolution","verification") and v in ("helpful","incorrect","unsafe","inconclusive")]

def feedback_audit(database,models,now=None):
    return {
        "assessments": [
            feedback_model_assessment(database, b, m, s, now)
            for b, m in models.items()
            if isinstance(m, str) and re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}", m)
            for s in ("analysis", "resolution", "verification")
        ],
        "automatic_retraining": False,
        "unverified_ai_suggestions_executable": False,
        "versioned_knowledge_base": True,
        "requires_human_curation": True,
        "authority": "none",
    }
