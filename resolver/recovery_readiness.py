"""Read-only assessment of existing export metadata; never claims successful restoration."""
import math
import re
import sqlite3
import time
from contextlib import closing

def recovery_rules(enrollment):
    if not isinstance(enrollment,list) or len(enrollment)>20:
        raise ValueError("Invalid recovery enrollment")
    result={}
    for rule in enrollment:
        if not isinstance(rule,dict) or set(rule)!={"device","minimum_copies","max_age_hours"}:
            raise ValueError("Invalid recovery rule")
        d,n,a=rule["device"],rule["minimum_copies"],rule["max_age_hours"]
        if not isinstance(d,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",d) or d in result or type(n) is not int or not 1<=n<=10 or type(a) is not int or not 1<=a<=720:
            raise ValueError("Invalid recovery rule")
        result[d]=(n,a)
    return result

def assess_recovery(device,metadata,minimum_copies,max_age_hours,now):
    base={"device":device,"restore_verified":False,"offsite_verified":False,"authority":"none","valid_exports":0,"latest_age_hours":None}
    if not isinstance(metadata,dict) or metadata.get("device")!=device or not isinstance(metadata.get("latest"),list):
        return {**base,"status":"unavailable"}
    seen=set()
    timestamps=[]
    for item in metadata["latest"][:10]:
        if not isinstance(item,dict):
            continue
        name,checksum,size=item.get("file"),item.get("sha256"),item.get("bytes")
        if not isinstance(name,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,256}",name) or name in seen or not isinstance(checksum,str) or not re.fullmatch(r"[a-f0-9]{64}",checksum) or type(size) is not int or size<=0:
            continue
        seen.add(name)
        stamp=item.get("modified")
        if type(stamp) in (float,int) and math.isfinite(stamp) and 0<stamp<=now+5:
            timestamps.append(stamp)
    base["valid_exports"]=len(seen)
    if timestamps:
        base["latest_age_hours"]=round(max(0,now-max(timestamps))/3600,2)
    if len(seen)<minimum_copies:
        status="insufficient_copies"
    elif len(timestamps)!=len(seen):
        status="freshness_unknown"
    elif now-max(timestamps)>max_age_hours*3600:
        status="stale_backup"
    else:
        status="metadata_ready_restore_unverified"
    return {**base,"status":status}

def recovery_collect(database,enrollment,reader,now=None):
    import json
    now=time.time() if now is None else now
    rules=recovery_rules(enrollment)
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("CREATE TABLE IF NOT EXISTS recovery_readiness (device TEXT PRIMARY KEY,observed REAL,result TEXT)")
    for device,(copies,age) in rules.items():
        try:
            metadata=reader({"device":device})
        except Exception:
            metadata=None
        result=assess_recovery(device,metadata,copies,age,now)
        with closing(sqlite3.connect(database)) as db,db:
            db.execute("INSERT INTO recovery_readiness VALUES (?,?,?) ON CONFLICT(device) DO UPDATE SET observed=excluded.observed,result=excluded.result WHERE excluded.observed>=recovery_readiness.observed",(device,now,json.dumps(result)))
    with closing(sqlite3.connect(database)) as db,db:
        for (device,) in db.execute("SELECT device FROM recovery_readiness").fetchall():
            if device not in rules:
                db.execute("DELETE FROM recovery_readiness WHERE device=? AND observed<=?",(device,now))

def recovery_snapshot(database,now=None):
    import json
    now=time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_readiness'").fetchone():
            return []
        rows=db.execute("SELECT device,observed,result FROM recovery_readiness ORDER BY device LIMIT 20").fetchall()
    return [{"device":d,"observed":t,"assessment":json.loads(raw) if -5<=now-t<=1800 else {"status":"stale_observation","restore_verified":False,"authority":"none"}} for d,t,raw in rows]

def recovery_readiness_worker():
    import os
    import json
    while True:
        try:
            if os.environ.get("INFRAOPS_RECOVERY_ENABLED")=="1":
                recovery_collect(DB,json.loads(os.environ.get("INFRAOPS_RECOVERY_ENROLLMENT","[]")),backup_status)
        except Exception as exc:
            print("Recovery readiness:",type(exc).__name__,flush=True)
        time.sleep(900)
