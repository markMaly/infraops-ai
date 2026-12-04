"""Deterministic, read-only maintenance backlog. Missing data never proves recovery."""
import hashlib
import json
import math
import re
import sqlite3
import time
from contextlib import closing

MAINTENANCE_RULES={
    "certificate":({"expired":("critical","restore_valid_certificate"),"hostname_mismatch":("high","review_tls_identity"),"chain_untrusted":("high","review_certificate_chain"),"not_yet_valid":("high","review_certificate_and_clock"),"expiring":("high","review_renewal_schedule")},{"healthy"}),
    "capacity":({"threshold_exceeded":("high","review_capacity"),"projected_threshold":("medium","plan_capacity_increase")},set()),
    "backup":({"insufficient_copies":("high","review_backup_copies"),"stale_backup":("high","review_backup_schedule"),"freshness_unknown":("medium","verify_backup_metadata")},{"metadata_ready_restore_unverified"}),
    "nas":({"health_warning":("high","inspect_storage_health"),"capacity_warning":("high","review_storage_capacity")},{"observed_normal"}),
    "prediction":({"sustained_pressure":("high","investigate_sustained_resource_pressure"),"rising_pressure":("medium","investigate_rising_resource_pressure")},{"observed_normal"}),
    "recurrence":({"repeated_incident":("medium","investigate_recurring_root_cause")},set()),
}

def maintenance_schema(db):
    db.execute("CREATE TABLE IF NOT EXISTS maintenance_items(id TEXT PRIMARY KEY,source TEXT,target TEXT,status TEXT,severity TEXT,action TEXT,state TEXT,first_seen REAL,last_seen REAL,occurrences INTEGER,last_evidence REAL)")
    db.execute("CREATE TABLE IF NOT EXISTS maintenance_events(seq INTEGER PRIMARY KEY,id TEXT,state TEXT,status TEXT,observed REAL)")
    
def maintenance_signal(source,target,status,observed,now):
    if source not in MAINTENANCE_RULES or not isinstance(target,str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,256}",target) or not isinstance(status,str) or type(observed) not in (int,float) or not math.isfinite(observed) or not -5<=now-observed<=1800:
        return None
    risks,healthy=MAINTENANCE_RULES[source]
    if status not in risks and status not in healthy:
        return None
    return {"source":source,"target":target,"status":status,"observed":observed,"risk":risks.get(status)}

def maintenance_collect_signals(database,enabled,now):
    output=[]
    with closing(sqlite3.connect(database)) as db:
        tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        for source,table,key in (("certificate","certificate_health","id"),("capacity","capacity_forecasts","id"),("backup","recovery_readiness","device"),("nas","nas_health_latest","device")):
            if source not in enabled or table not in tables:
                continue
            try:
                rows=db.execute("SELECT "+key+",observed,result FROM "+table+" WHERE observed BETWEEN ? AND ? LIMIT 100",(now-1800,now+5)).fetchall()
                for target,stamp,raw in rows:
                    try:
                        value=json.loads(raw)
                        if source=="nas":
                            if value.get("kind") not in ("disk_healthy","pool_healthy","pool_used_percent"):
                                continue
                            target+=":"+value["kind"]+":"+value["resource"]
                            sample=value.get("sample_time")
                            if type(sample) not in (int,float) or not -5<=now-sample<=300:
                                continue
                            stamp=min(stamp,sample)
                        if source=="certificate" and value.get("status") in ("healthy","expiring") and type(value.get("expiry")) in (int,float) and value["expiry"]<=now:
                            value["status"]="expired"
                        signal=maintenance_signal(source,target,value.get("status"),stamp,now)
                        if signal:
                            output.append(signal)
                    except (ValueError,TypeError,KeyError,AttributeError):
                        continue
            except sqlite3.Error:
                continue
        if "recurrence" in enabled and "resolver_episodes" in tables:
            rows=db.execute("SELECT fingerprint,MAX(started),COUNT(*) FROM resolver_episodes WHERE started BETWEEN ? AND ? GROUP BY fingerprint HAVING COUNT(*)>=3 ORDER BY MAX(started) DESC LIMIT 100",(now-7*86400,now)).fetchall()
            for fingerprint,stamp,count in rows:
                if isinstance(fingerprint,str) and re.fullmatch(r"[a-f0-9]{64}",fingerprint):
                    output.append({"source":"recurrence","target":fingerprint,"status":"repeated_incident","observed":stamp,"risk":MAINTENANCE_RULES["recurrence"][0]["repeated_incident"]})
    return output

def maintenance_update(database,signals,now):
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        maintenance_schema(db)
        for signal in signals:
            source,target,status,stamp,risk=(signal[k] for k in ("source","target","status","observed","risk"))
            ident=hashlib.sha256((source+":"+target).encode()).hexdigest()
            old=db.execute("SELECT status,state,last_evidence FROM maintenance_items WHERE id=?",(ident,)).fetchone()
            if old and stamp<=old[2]:
                continue
            if risk:
                severity,action=risk
                if old:
                    db.execute("UPDATE maintenance_items SET status=?,severity=?,action=?,state='open',last_seen=?,last_evidence=?,occurrences=occurrences+? WHERE id=?",(status,severity,action,now,stamp,int(old[1]!="open"),ident))
                else:
                    db.execute("INSERT INTO maintenance_items VALUES (?,?,?,?,?,?,'open',?,?,1,?)",(ident,source,target,status,severity,action,now,now,stamp))
                if not old or old[:2]!=(status,"open"):
                    db.execute("INSERT INTO maintenance_events(id,state,status,observed) VALUES (?,'open',?,?)",(ident,status,now))
            elif old:
                db.execute("UPDATE maintenance_items SET state='cleared_observed',status=?,last_seen=?,last_evidence=? WHERE id=?",(status,now,stamp,ident))
                if old[1]=="open":
                    db.execute("INSERT INTO maintenance_events(id,state,status,observed) VALUES (?,'cleared_observed',?,?)",(ident,status,now))
        db.execute("DELETE FROM maintenance_events WHERE seq < (SELECT COALESCE(MAX(seq),0)-9999 FROM maintenance_events)")

def maintenance_snapshot(database,now=None):
    now=time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='maintenance_items'").fetchone():
            return []
        rows=db.execute("SELECT id,source,target,status,severity,action,state,first_seen,last_seen,occurrences,last_evidence FROM maintenance_items ORDER BY CASE state WHEN 'open' THEN 0 ELSE 1 END,CASE severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END,last_seen DESC LIMIT 200").fetchall()
    result=[]
    for row in rows:
        item=dict(zip(("id","source","target","status","severity","action","state","first_seen","last_seen","occurrences","last_evidence"),row))
        item["evidence_stale"]=now-item["last_evidence"]>(7*86400 if item["source"]=="recurrence" else 1800)
        item["authority"]="none"
        item["automatic_write"]=False
        result.append(item)
    return result

def preventive_maintenance_worker():
    import os
    flags={"certificate":"INFRAOPS_CERTIFICATE_HEALTH_ENABLED","capacity":"INFRAOPS_CAPACITY_ENABLED","backup":"INFRAOPS_RECOVERY_ENABLED","nas":"INFRAOPS_NAS_HEALTH_ENABLED","recurrence":"INFRAOPS_MAINTENANCE_RECURRENCE"}
    while True:
        try:
            if os.environ.get("INFRAOPS_MAINTENANCE_ENABLED")=="1":
                enabled={k for k,v in flags.items() if os.environ.get(v)=="1"}
                now=time.time()
                signals=maintenance_collect_signals(DB,enabled,now)
                if os.environ.get("INFRAOPS_PREDICTIVE_PREVENTION_ENABLED")=="1":
                    signals.extend(prevention_maintenance_signals(DB,now))
                maintenance_update(DB,signals,now)
        except Exception as exc:
            print("Preventive maintenance:",type(exc).__name__,flush=True)
        time.sleep(600)
