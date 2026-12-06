"""Bridge confirmed certificate maintenance findings into existing recovery lifecycle.

Certificate renewal and explicitly bound predictive recovery checks are supported.
Predictions alone never authorize writes. No new executor authority is introduced.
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
        # Revalidate live stop and policy inside the same transaction as enqueue.
        # Legacy offline fixtures may omit settings; production has a singleton.
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='resolver_settings'").fetchone():
            row=db.execute("SELECT data FROM resolver_settings WHERE id=1").fetchone()
            if not row:
                return []
            try:
                current=json.loads(row[0])
            except (ValueError,TypeError):
                return []
            if not isinstance(current,dict) or current.get("auto_mode")!="full" or current.get("emergency_stop") is not False:
                return []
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


def preventive_prediction_bindings(entries):
    """Fixed mapping to existing service/container start contracts, never restart."""
    if not isinstance(entries,list) or len(entries)>20:
        raise ValueError("Invalid prediction bindings")
    result={}
    identities=set()
    allowed={"cpu_pressure","memory_pressure","dns_failure","link_failure","storage_io","storage_capacity"}
    for e in entries:
        if not isinstance(e,dict) or set(e)!={"device","category","instance","kind","resource"}:
            raise ValueError("Invalid prediction binding")
        if not all(isinstance(v,str) and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",v) for v in e.values()):
            raise ValueError("Invalid prediction identity")
        key=(e["device"],e["category"])
        identity=(e["kind"],e["instance"])
        if e["category"] not in allowed or e["kind"] not in ("ubuntu","technitium","docker") or key in result or identity in identities:
            raise ValueError("Unsupported or duplicate prediction binding")
        if e["kind"]=="technitium" and e["category"]!="dns_failure":
            raise ValueError("DNS binding requires DNS evidence")
        if e["category"] in ("storage_io","storage_capacity","link_failure"):
            raise ValueError("Storage and link pressure remain advisory")
        if e["kind"]!="technitium" and e["category"]=="dns_failure":
            raise ValueError("DNS evidence requires DNS binding")
        result[key]=dict(e)
        identities.add(identity)
    return result

def preventive_prediction_labels(spec):
    kind=spec["kind"]
    if kind=="docker":
        return {"alertname":"InfraOps monitoring container stopped","infraops_action":"recover_container","instance":spec["instance"],"service":spec["resource"]}
    return {"alertname":"InfraOps Technitium stopped" if kind=="technitium" else "InfraOps Linux service stopped","infraops_action":"recover_technitium" if kind=="technitium" else "recover_linux_service","instance":spec["instance"]}

def preventive_prediction_candidate(db,spec,now):
    row=db.execute("""SELECT m.id,m.occurrences,m.last_evidence,p.observed,p.sample,p.status,p.streak
      FROM maintenance_items m JOIN prevention_state p ON m.target=p.device||':'||p.category
      WHERE m.source='prediction' AND m.state='open' AND p.device=? AND p.category=?
      AND m.status=p.status AND p.status IN ('rising_pressure','sustained_pressure')""",(spec["device"],spec["category"])).fetchone()
    if not row:
        return None
    item,occurrence,evidence,observed,sample,status,streak=row
    if type(occurrence) is not int or occurrence<1 or type(streak) is not int or streak<2:
        return None
    if not all(type(v) in (float,int) and math.isfinite(v) and 0<=now-v<=900 for v in (evidence,observed,sample)) or evidence>sample or sample>observed:
        return None
    return item,occurrence

def preventive_prediction_target(spec,service_target,docker_target):
    labels=preventive_prediction_labels(spec)
    target=docker_target(labels) if spec["kind"]=="docker" else service_target(labels)
    if not isinstance(target,dict):
        return False
    if spec["kind"]=="docker":
        return target.get("service")==spec["resource"]
    return target.get("kind")==spec["kind"] and target.get("device")==spec["resource"] and spec["device"]==spec["resource"]

def preventive_prediction_enqueue(database,entries,service_target,docker_target,settings,now=None):
    now=time.time() if now is None else now
    if settings.get("auto_mode")!="full" or settings.get("emergency_stop") is not False:
        return []
    created=[]
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        preventive_schema(db)
        # Revalidate live stop and policy inside the same transaction as enqueue.
        # Legacy offline fixtures may omit settings; production has a singleton.
        if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='resolver_settings'").fetchone():
            row=db.execute("SELECT data FROM resolver_settings WHERE id=1").fetchone()
            if not row:
                return []
            try:
                current=json.loads(row[0])
            except (ValueError,TypeError):
                return []
            if not isinstance(current,dict) or current.get("auto_mode")!="full" or current.get("emergency_stop") is not False:
                return []
        tables={x[0] for x in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"maintenance_items","prevention_state","resolver_cases","incidents","resolver_episodes"}<=tables:
            return []
        for spec in preventive_prediction_bindings(entries).values():
            if not preventive_prediction_target(spec,service_target,docker_target):
                continue
            candidate=preventive_prediction_candidate(db,spec,now)
            if not candidate:
                continue
            item,occurrence=candidate
            if db.execute("SELECT 1 FROM preventive_deliveries WHERE item=? AND occurrence=?",(item,occurrence)).fetchone():
                continue
            labels=preventive_prediction_labels(spec)
            active=False
            for raw, in db.execute("SELECT i.event FROM incidents i JOIN resolver_cases c ON c.id=i.id WHERE c.phase NOT IN ('resolved','escalated','observing')"):
                other=json.loads(raw).get("labels",{})
                if all(other.get(k)==v for k,v in labels.items()):
                    active=True
                    break
            if active:
                continue
            incident=preventive_case_id(item,occurrence)
            fingerprint=hashlib.sha256(("preventive-prediction:"+item).encode()).hexdigest()
            event={"id":incident,"fingerprint":fingerprint,"received":now,"status":"firing","labels":labels,"origin":"preventive_maintenance","maintenance_item":item,"maintenance_occurrence":occurrence,"prediction_binding":spec}
            if db.execute("SELECT 1 FROM resolver_cases WHERE id=?",(incident,)).fetchone():
                continue
            db.execute("INSERT INTO resolver_cases(id,fingerprint,phase,generation,attempts,operation,next_at,started,attempt_at,grafana,last_received,detail) VALUES (?,?,'diagnosing',1,0,NULL,?,?,NULL,'firing',?,'Predictive recovery assessment; independent failure required')",(incident,fingerprint,now,now,now))
            db.execute("INSERT INTO incidents VALUES (?,?,?,?,?,?,?,?)",(incident,json.dumps(event),"queued",now,now,str(uuid.uuid4()),"",""))
            db.execute("INSERT INTO resolver_episodes VALUES (?,?,?, ?,NULL,NULL)",(incident,1,fingerprint,now))
            db.execute("INSERT INTO preventive_deliveries VALUES (?,?,?,?)",(item,occurrence,incident,now))
            created.append(incident)
    return created

def preventive_prediction_authorized(database,event,entries,service_target,docker_target,now=None):
    now=time.time() if now is None else now
    spec=event.get("prediction_binding")
    if event.get("origin")!="preventive_maintenance" or not isinstance(spec,dict):
        return False
    if preventive_prediction_bindings(entries).get((spec.get("device"),spec.get("category")))!=spec:
        return False
    if event.get("labels")!=preventive_prediction_labels(spec) or not preventive_prediction_target(spec,service_target,docker_target):
        return False
    with closing(sqlite3.connect(database)) as db:
        candidate=preventive_prediction_candidate(db,spec,now)
        if not candidate or candidate!=(event.get("maintenance_item"),event.get("maintenance_occurrence")) or event.get("id")!=preventive_case_id(*candidate):
            return False
        return bool(db.execute("SELECT 1 FROM preventive_deliveries WHERE item=? AND occurrence=? AND incident=?",(*candidate,event["id"])).fetchone())


def preventive_advisory_snapshot(database,now=None):
    """Explicit operator actions for risks without an accepted preventive write.
    Never infer a device repair from resource pressure or missing telemetry.
    """
    now=time.time() if now is None else now
    actions={
        "storage_io":("inspect_storage_latency","Inspect pool and disk health; review workload and backup readiness."),
        "storage_capacity":("plan_storage_capacity","Review capacity and retention; do not delete data automatically."),
        "link_failure":("verify_redundant_connectivity","Verify primary, backup, client and independent management paths."),
        "cpu_pressure":("inspect_cpu_workload","Review sustained workload before changing running services."),
        "memory_pressure":("inspect_memory_workload","Review memory usage before changing running services."),
        "dns_failure":("verify_dns_redundancy","Check each enrolled DNS endpoint independently."),
    }
    output=[]
    with closing(sqlite3.connect(database)) as db:
        tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"maintenance_items","prevention_state"}<=tables:
            return []
        rows=db.execute("""SELECT m.id,m.occurrences,p.device,p.category,m.last_evidence,p.observed,p.sample,p.status,p.streak
          FROM maintenance_items m JOIN prevention_state p ON m.target=p.device||':'||p.category
          WHERE m.source='prediction' AND m.state='open' AND m.status=p.status
          AND p.status IN ('rising_pressure','sustained_pressure') ORDER BY p.observed DESC LIMIT 100""").fetchall()
    for item,occurrence,device,category,evidence,observed,sample,status,streak in rows:
        if category not in actions or type(streak) is not int or streak<2 or type(occurrence) is not int or occurrence<1:
            continue
        if not all(type(v) in (float,int) and math.isfinite(v) and 0<=now-v<=900 for v in (evidence,observed,sample)) or not evidence<=sample<=observed:
            continue
        action,detail=actions[category]
        output.append({"item":item,"occurrence":occurrence,"device":device,"category":category,"status":status,"sample_time":sample,"action":action,"detail":detail,"authority":"none","automatic_write":False,"requires_operator_review":True})
    return output
