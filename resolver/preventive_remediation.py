"""Bridge confirmed certificate maintenance findings into existing recovery lifecycle.

Only certificate renewal is supported. Resource pressure, backups, storage and
network predictions are advisory; they never create executable work. No new
executor authority is introduced.
"""
import hashlib
import json
import math
import re
import sqlite3
import time
import uuid
from contextlib import closing

def preventive_certificate_bindings(entries):
    if not isinstance(entries,list) or len(entries)>20:
        raise ValueError("Invalid preventive enrollment")
    result={}
    instances=set()
    for e in entries:
        if not isinstance(e,dict) or set(e)!={"certificate_id","instance"}:
            raise ValueError("Invalid preventive binding")
        ident,instance=e["certificate_id"],e["instance"]
        if not isinstance(ident,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",ident) or not isinstance(instance,str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,64}",instance) or ident in result or instance in instances:
            raise ValueError("Invalid or duplicate preventive identity")
        result[ident]=instance
        instances.add(instance)
    return result

def preventive_schema(db):
    db.execute("CREATE TABLE IF NOT EXISTS preventive_deliveries(item TEXT,occurrence INTEGER,incident TEXT NOT NULL,created REAL NOT NULL,PRIMARY KEY(item,occurrence))")

def preventive_case_id(item,occurrence):
    return hashlib.sha256(("preventive-certificate:"+item+":"+str(occurrence)).encode()).hexdigest()

def preventive_candidate(db,ident,now):
    row=db.execute("""SELECT m.id,m.occurrences,m.last_evidence,c.observed,c.result
      FROM maintenance_items m JOIN certificate_health c ON c.id=m.target
      WHERE m.source='certificate' AND m.target=? AND m.state='open' AND m.status='expiring'""",(ident,)).fetchone()
    if not row:
        return None
    item,occurrence,evidence,observed,raw=row
    try:
        result=json.loads(raw)
    except (ValueError,TypeError):
        return None
    if not isinstance(result,dict):
        return None
    expiry=result.get("expiry")
    if type(occurrence) is not int or occurrence<1 or not all(type(v) in (int,float) and math.isfinite(v) for v in (evidence,observed,expiry)) or not 0<=now-evidence<=900 or not 0<=now-observed<=900 or expiry<=now or result.get("status")!="expiring" or result.get("verified_chain") is not True:
        return None
    return item,occurrence

def preventive_enqueue(database,bindings,maintenance_target,settings,now=None):
    """Atomic SQLite enqueue; avoids spool replay and keeps provenance distinct."""
    now=time.time() if now is None else now
    if settings.get("auto_mode")!="full" or settings.get("emergency_stop") is not False:
        return []
    created=[]
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        preventive_schema(db)
        tables={x[0] for x in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"maintenance_items","certificate_health","resolver_cases","incidents","resolver_episodes"}<=tables:
            return []
        for ident,instance in preventive_certificate_bindings(bindings).items():
            labels={"alertname":"InfraOps certificate expiring","instance":instance,"certificate_id":ident}
            target=maintenance_target(labels)
            if not isinstance(target,dict) or target.get("kind")!="certificate" or target.get("resource")!=ident:
                continue
            candidate=preventive_candidate(db,ident,now)
            if not candidate:
                continue
            item,occurrence=candidate
            if db.execute("SELECT 1 FROM preventive_deliveries WHERE item=? AND occurrence=?",(item,occurrence)).fetchone():
                continue
            # Existing active incident on the same certificate takes precedence.
            active=False
            for raw, in db.execute("SELECT i.event FROM incidents i JOIN resolver_cases c ON c.id=i.id WHERE c.phase NOT IN ('resolved','escalated','observing')"):
                try:
                    other=json.loads(raw).get("labels",{})
                    if other.get("alertname")==labels["alertname"] and other.get("certificate_id")==ident:
                        active=True
                        break
                except (ValueError,TypeError,AttributeError):
                    continue
            if active:
                continue
            incident=preventive_case_id(item,occurrence)
            fingerprint=hashlib.sha256(("preventive-certificate:"+ident).encode()).hexdigest()
            event={"id":incident,"fingerprint":fingerprint,"received":now,"status":"firing","labels":labels,"origin":"preventive_maintenance","maintenance_item":item,"maintenance_occurrence":occurrence}
            if db.execute("SELECT 1 FROM resolver_cases WHERE id=?",(incident,)).fetchone():
                continue
            db.execute("INSERT INTO resolver_cases(id,fingerprint,phase,generation,attempts,operation,next_at,started,attempt_at,grafana,last_received,detail) VALUES (?,?,'diagnosing',1,0,NULL,?,?,NULL,'firing',?,'Preventive certificate maintenance; internal lifecycle')",(incident,fingerprint,now,now,now))
            db.execute("INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?)",(incident,json.dumps(event),"queued",now,now,str(uuid.uuid4()),"",""))
            db.execute("INSERT INTO resolver_episodes VALUES (?,?,?, ?,NULL,NULL)",(incident,1,fingerprint,now))
            db.execute("INSERT INTO preventive_deliveries VALUES (?,?,?,?)",(item,occurrence,incident,now))
            created.append(incident)
    return created

def preventive_authorized(database,event,bindings,now=None):
    """Revalidate provenance and live backlog immediately before preventive dispatch."""
    now=time.time() if now is None else now
    if event.get("origin")!="preventive_maintenance":
        return False
    labels=event.get("labels",{})
    if not isinstance(labels,dict) or labels.get("alertname")!="InfraOps certificate expiring":
        return False
    ident=labels.get("certificate_id")
    if not isinstance(ident,str) or not isinstance(labels.get("instance"),str) or preventive_certificate_bindings(bindings).get(ident)!=labels.get("instance"):
        return False
    with closing(sqlite3.connect(database)) as db:
        candidate=preventive_candidate(db,ident,now)
        if not candidate or candidate!=(event.get("maintenance_item"),event.get("maintenance_occurrence")):
            return False
        if event.get("id")!=preventive_case_id(*candidate):
            return False
        return bool(db.execute("SELECT 1 FROM preventive_deliveries WHERE item=? AND occurrence=? AND incident=?",(*candidate,event.get("id"))).fetchone())


def preventive_mark_verified(db,incident,generation):
    """Close the synthetic firing lifecycle only after independent verification.

    Caller must hold the same transaction that records the verified outcome.
    Real Grafana incidents are deliberately untouched.
    """
    row=db.execute("SELECT i.event FROM incidents i JOIN resolver_cases c ON c.id=i.id WHERE i.id=? AND c.generation=?",(incident,generation)).fetchone()
    if not row:
        return False
    event=json.loads(row[0])
    if event.get("origin")!="preventive_maintenance":
        return False
    if not db.execute("SELECT 1 FROM preventive_deliveries WHERE incident=? AND item=? AND occurrence=?",(incident,event.get("maintenance_item"),event.get("maintenance_occurrence"))).fetchone():
        raise ValueError("Unrecognized preventive lifecycle")
    db.execute("UPDATE resolver_cases SET grafana='resolved' WHERE id=? AND generation=?",(incident,generation))
    return True
