"""Administrator-defined, versioned desired state; read-only compliance evaluation."""
import hashlib
import json
import re
import sqlite3
import time
from contextlib import closing

DESIRED_FIELDS=frozenset(("telnet_enabled","ftp_enabled","http_enabled","api_plain_enabled","ssh_enabled","https_enabled","api_tls_enabled"))
DESIRED_FIELD_IMPACT={
    "telnet_enabled":{"security_impact":"elevated","operational_impact":"limited"},
    "ftp_enabled":{"security_impact":"elevated","operational_impact":"limited"},
    "http_enabled":{"security_impact":"elevated","operational_impact":"limited"},
    "api_plain_enabled":{"security_impact":"elevated","operational_impact":"limited"},
    "ssh_enabled":{"security_impact":"limited","operational_impact":"elevated"},
    "https_enabled":{"security_impact":"limited","operational_impact":"elevated"},
    "api_tls_enabled":{"security_impact":"limited","operational_impact":"elevated"},
}

def desired_state_rules(enrollment):
    if not isinstance(enrollment,list) or len(enrollment)>20:
        raise ValueError("Invalid compliance enrollment")
    result=[]
    devices=set()
    for entry in enrollment:
        if not isinstance(entry,dict) or set(entry)!={"device","expected"}:
            raise ValueError("Invalid desired state")
        device,expected=entry["device"],entry["expected"]
        if not isinstance(device,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",device) or device in devices:
            raise ValueError("Invalid device identity")
        if not isinstance(expected,dict) or not expected or set(expected)-DESIRED_FIELDS or any(type(v) is not bool for v in expected.values()):
            raise ValueError("Unsupported desired state field")
        devices.add(device)
        version=hashlib.sha256(json.dumps(expected,sort_keys=True,separators=(",",":")).encode()).hexdigest()
        result.append((device,expected,version))
    return result

def compliance_collect(database,enrollment,rpc,now=None):
    now=time.time() if now is None else now
    rules=desired_state_rules(enrollment)
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("CREATE TABLE IF NOT EXISTS compliance_latest (device TEXT,field TEXT,version TEXT,expected INTEGER,observed_value INTEGER,status TEXT,observed REAL,PRIMARY KEY(device,field))")
        db.execute("CREATE TABLE IF NOT EXISTS compliance_history (seq INTEGER PRIMARY KEY,device TEXT,field TEXT,version TEXT,status TEXT,observed REAL)")
    active=set()
    for device,expected,version in rules:
        for field,wanted in sorted(expected.items()):
            active.add((device,field))
            actual=None
            try:
                reply=rpc({"_ui":"routeros_compliance_read","device":device,"field":field})
                if reply.get("status")=="observed" and reply.get("device")==device and reply.get("field")==field and type(reply.get("value")) is bool:
                    actual=reply["value"]
            except Exception:
                pass
            status="unknown" if actual is None else "compliant" if actual==wanted else "drift"
            with closing(sqlite3.connect(database)) as db,db:
                db.execute("BEGIN IMMEDIATE")
                previous=db.execute("SELECT version,status,observed FROM compliance_latest WHERE device=? AND field=?",(device,field)).fetchone()
                if previous and previous[2]>now:
                    continue
                db.execute("INSERT OR REPLACE INTO compliance_latest VALUES (?,?,?,?,?,?,?)",(device,field,version,int(wanted),None if actual is None else int(actual),status,now))
                if not previous or previous[:2]!=(version,status):
                    db.execute("INSERT INTO compliance_history(device,field,version,status,observed) VALUES (?,?,?,?,?)",(device,field,version,status,now))
    with closing(sqlite3.connect(database)) as db,db:
        for device,field in db.execute("SELECT device,field FROM compliance_latest").fetchall():
            if (device,field) not in active:
                db.execute("DELETE FROM compliance_latest WHERE device=? AND field=? AND observed<=?",(device,field,now))
        # Bounded audit storage: preserve the last 10,000 transitions.
        db.execute("DELETE FROM compliance_history WHERE seq < (SELECT COALESCE(MAX(seq),0)-9999 FROM compliance_history)")

def compliance_snapshot(database,now=None):
    now=time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='compliance_latest'").fetchone():
            return {"checks":[],"history":[],"authority":"none"}
        rows=db.execute("SELECT device,field,version,expected,observed_value,status,observed FROM compliance_latest ORDER BY device,field LIMIT 140").fetchall()
        history=db.execute("SELECT device,field,version,status,observed FROM compliance_history ORDER BY seq DESC LIMIT 100").fetchall()
    checks=[]
    for d,f,v,e,a,s,t in rows:
        impact=DESIRED_FIELD_IMPACT.get(f,{"security_impact":"limited","operational_impact":"limited"})
        status=s if -5<=now-t<=1800 else "stale"
        checks.append({"device":d,"field":f,"policy_version":v,"expected":bool(e),"actual":None if a is None or not -5<=now-t<=1800 else bool(a),"status":status,"observed":t,**impact,"authority":"none"})
    return {"checks":checks,"history":[dict(zip(("device","field","policy_version","status","observed"),r)) for r in history],"authority":"none"}

def compliance_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_COMPLIANCE_ENABLED")=="1":
                compliance_collect(DB,json.loads(os.environ.get("INFRAOPS_DESIRED_STATE","[]")),device_rpc)
        except Exception as exc:
            print("Compliance worker:",type(exc).__name__,flush=True)
        time.sleep(900)
