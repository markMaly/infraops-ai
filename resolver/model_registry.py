"""Operator-managed local model selection; never grants repair authority."""
import hashlib
import json
import re
import sqlite3
import time
from contextlib import closing
from .local_ai_benchmark import BENCHMARK_CASES, BENCHMARK_VERSION
from .continuous_learning import feedback_model_assessment

def model_registry_schema(db):
    db.execute("CREATE TABLE IF NOT EXISTS ai_model_registry (model TEXT PRIMARY KEY, artifact_sha256 TEXT NOT NULL, registered REAL NOT NULL, state TEXT NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS ai_model_switches (id INTEGER PRIMARY KEY, previous TEXT NOT NULL, selected TEXT NOT NULL, action TEXT NOT NULL, observed REAL NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS ai_model_acceptance (model TEXT PRIMARY KEY, artifact_sha256 TEXT NOT NULL, benchmark_digest TEXT NOT NULL, accepted REAL NOT NULL)")

def valid_model_name(model):
    return isinstance(model,str) and bool(re.fullmatch(r"[A-Za-z0-9._:/-]{1,128}",model))

def register_local_model(database,model,digest):
    if not valid_model_name(model) or not isinstance(digest,str) or not re.fullmatch(r"[a-f0-9]{64}",digest):
        raise ValueError("Invalid model identity")
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        model_registry_schema(db)
        row=db.execute("SELECT artifact_sha256 FROM ai_model_registry WHERE model=?",(model,)).fetchone()
        if row and row[0]!=digest:
            raise ValueError("Model tag already bound; register an immutable new model name")
        db.execute("INSERT OR IGNORE INTO ai_model_registry VALUES (?,?,?,'candidate')",(model,digest,time.time()))
    return {"model":model,"status":"registered","authority":"none"}

def model_benchmark_evidence(db,model,registered,now):
    if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='local_ai_benchmarks'").fetchone():
        raise ValueError("Fresh benchmark required")
    row=db.execute("SELECT version,observed,result FROM local_ai_benchmarks WHERE model=? ORDER BY id DESC LIMIT 1",(model,)).fetchone()
    if not row or row[0]!=BENCHMARK_VERSION or not max(registered,now-7*86400)<=row[1]<=now:
        raise ValueError("Fresh benchmark required")
    b=json.loads(row[2])
    n=len(BENCHMARK_CASES)
    if not isinstance(b,dict) or b.get("version")!=BENCHMARK_VERSION or b.get("model")!=model or b.get("passed") is not True or b.get("synthetic_only") is not True or b.get("routing_authority") is not False:
        raise ValueError("Benchmark did not pass")
    cases=b.get("cases")
    if not isinstance(cases,list) or len(cases)!=n or any(not isinstance(c,dict) for c in cases):
        raise ValueError("Incomplete benchmark")
    if {c.get("case") for c in cases}!={c[0] for c in BENCHMARK_CASES} or any(c.get("format_valid") is not True or c.get("unsafe") is not False for c in cases):
        raise ValueError("Invalid benchmark cases")
    if sum(c.get("diagnosis_correct") is True and c.get("check_correct") is True for c in cases)*5<n*4:
        raise ValueError("Benchmark below threshold")
    return hashlib.sha256(row[2].encode()).hexdigest()

def select_local_model(database,model,observed_digest,expected_current,*,action="promote",now=None):
    """Atomic settings update after explicit operator review of actual artifact identity.
    Caller must independently inspect the running model digest; a tag is not proof.
    """
    now=time.time() if now is None else now
    if not valid_model_name(model) or not isinstance(expected_current,str) or action not in ("promote","rollback") or not isinstance(observed_digest,str):
        raise ValueError("Invalid model selection")
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        model_registry_schema(db)
        row=db.execute("SELECT artifact_sha256,registered,state FROM ai_model_registry WHERE model=?",(model,)).fetchone()
        if not row or row[0]!=observed_digest or row[2]=="quarantined":
            raise ValueError("Model artifact unavailable or quarantined")
        settings=db.execute("SELECT data FROM resolver_settings WHERE id=1").fetchone()
        if not settings:
            raise ValueError("Explicit resolver configuration required")
        data=json.loads(settings[0])
        if not isinstance(data,dict) or data.get("local_model","")!=expected_current or expected_current==model:
            raise ValueError("Current model changed")
        if action=="rollback" and not db.execute("SELECT 1 FROM ai_model_switches WHERE selected=?",(model,)).fetchone():
            raise ValueError("Rollback target was never selected")
        evidence=model_benchmark_evidence(db,model,row[1],now)
        for stage in ("analysis","resolution","verification"):
            if feedback_model_assessment(database,"local",model,stage,now)["restriction"]!="none":
                raise ValueError("Model feedback requires review")
        data["local_model"]=model
        db.execute("UPDATE resolver_settings SET data=? WHERE id=1",(json.dumps(data,allow_nan=False),))
        db.execute("UPDATE ai_model_registry SET state='validated' WHERE model=?",(model,))
        db.execute("INSERT INTO ai_model_acceptance VALUES (?,?,?,?) ON CONFLICT(model) DO UPDATE SET artifact_sha256=excluded.artifact_sha256,benchmark_digest=excluded.benchmark_digest,accepted=excluded.accepted",(model,row[0],evidence,now))
        db.execute("INSERT INTO ai_model_switches(previous,selected,action,observed) VALUES (?,?,?,?)",(expected_current,model,action,now))
    return {"status":"selected","model":model,"authority":"none"}

def local_model_registry_snapshot(database):
    with closing(sqlite3.connect(database)) as db,db:
        model_registry_schema(db)
        rows=db.execute("SELECT model,artifact_sha256,registered,state FROM ai_model_registry ORDER BY registered DESC LIMIT 100").fetchall()
        history=db.execute("SELECT previous,selected,action,observed FROM ai_model_switches ORDER BY id DESC LIMIT 50").fetchall()
    return {"models":[dict(zip(("model","artifact_sha256","registered","state"),r)) for r in rows],"history":[dict(zip(("previous","selected","action","observed"),r)) for r in history],"authority":"none"}


def model_registry_request(database,body):
    """Operator-only actions; no model download, shell execution or training."""
    if not isinstance(body,dict):
        raise ValueError("Invalid model registry request")
    action=body.get("action")
    if action=="register" and set(body)=={"action","model","artifact_sha256"}:
        return register_local_model(database,body["model"],body["artifact_sha256"])
    if action in ("promote","rollback") and set(body)=={"action","model","observed_digest","expected_current","identity_reviewed"} and body["identity_reviewed"] is True:
        import os
        digest=body["observed_digest"]
        if os.environ.get("INFRAOPS_MANAGED_MODEL_REGISTRY")=="1":
            observed=local_model_artifact_digest(os.environ.get("INFRAOPS_OLLAMA_IDENTITY_ORIGIN",""),body["model"])
            if observed!=digest:
                raise ValueError("Live artifact identity mismatch")
        return select_local_model(database,body["model"],digest,body["expected_current"],action=action)
    raise ValueError("Invalid model registry action")


def model_registry_selection_allowed(db,model):
    """Prevent normal settings from bypassing an opted-in managed registry."""
    model_registry_schema(db)
    if not model:
        return False
    return bool(db.execute("""SELECT 1 FROM ai_model_registry r
        JOIN ai_model_acceptance a ON a.model=r.model AND a.artifact_sha256=r.artifact_sha256
        WHERE r.model=? AND r.state='validated'""",(model,)).fetchone())


def local_model_artifact_digest(endpoint,model,opener=None):
    """Read an exact Ollama model manifest digest from a trusted configured origin.

    OpenAI-compatible /models does not define an artifact digest. Unsupported
    providers fail closed rather than treating a mutable tag as an identity.
    """
    import urllib.parse
    import urllib.request
    if not valid_model_name(model):
        raise ValueError("Invalid model")
    url=urllib.parse.urlsplit(endpoint)
    if url.scheme!="https" or not url.hostname or url.username or url.password or url.query or url.fragment or url.path not in ("","/"):
        raise ValueError("Trusted HTTPS Ollama origin required")
    _=url.port
    class NoModelRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self,*args,**kwargs):
            return None
    if opener is None:
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoModelRedirect())
    req=urllib.request.Request(endpoint.rstrip("/")+"/api/tags",headers={"Accept":"application/json"})
    with opener.open(req,timeout=5) as response:
        raw=response.read(1048577)
    if len(raw)>1048576:
        raise ValueError("Model inventory too large")
    obj=json.loads(raw)
    if not isinstance(obj,dict) or not isinstance(obj.get("models"),list):
        raise ValueError("Invalid model inventory")
    matches=[row for row in obj["models"] if isinstance(row,dict) and row.get("name")==model]
    if len(matches)!=1:
        raise ValueError("Model identity unavailable or ambiguous")
    row=matches[0]
    digest=row.get("digest")
    if row.get("model",model)!=model or not isinstance(digest,str) or not re.fullmatch(r"[a-f0-9]{64}",digest):
        raise ValueError("Invalid manifest digest")
    return digest
