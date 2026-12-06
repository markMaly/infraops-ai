"""Manual service restart bound to a single agent reservation.
No arbitrary command or model-triggered approval is accepted.
"""
import os
import re
import time
import json
import sqlite3
import hashlib
from pathlib import Path
from contextlib import closing
from .executor_guard import trusted_agent_database,recovery_domain_conflict
from .repair_transaction import execute_repair_transaction
from .production_device_adapters import production_fence_required,production_service_write
from .rollback_snapshot_store import production_snapshot_store
from .rollback_engine import capture_rollback

def bound_service_agent_case(dispatch,device,phase):
    try:
        path=Path(os.environ.get("INFRAOPS_AGENT_STOP_DATABASE",""))
        if not trusted_agent_database(path):
            return False
        with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=1)) as db:
            db.execute("BEGIN")
            if db.execute("SELECT 1 FROM recovery_reservations WHERE dispatch<>? AND (target LIKE 'network:%' OR target=?) LIMIT 1",(dispatch,"docker:"+device)).fetchone() or recovery_domain_conflict(db,"service:"+device,dispatch):
                return False
            rows=db.execute("""SELECT c.id,c.generation,c.operation FROM recovery_reservations r
              JOIN resolver_cases c ON c.id=r.incident AND c.generation=r.generation
              WHERE r.dispatch=? AND r.target=? AND r.state='claimed'
              AND c.phase=? AND c.grafana='firing' AND c.attempts=1""",(dispatch,"service:"+device,phase)).fetchall()
        if len(rows)!=1:
            return False
        ident,generation,operation=rows[0]
        return dispatch==hashlib.sha256((ident+":service:"+str(generation)).encode()).hexdigest() and operation==(dispatch if phase=="awaiting_approval" else None)
    except Exception:
        return False

def bound_service_propose(q):
    if set(q)!={"_ui","device","expected_unit","dispatch_id"}:
        raise ValueError("Invalid bound proposal")
    device,unit,dispatch=(q[k] for k in ("device","expected_unit","dispatch_id"))
    if not isinstance(device,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",device) or not isinstance(unit,str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,79}\.service",unit) or not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
        raise ValueError("Invalid bound identity")
    with LOCK:
        if executor_stop_active() or not bound_service_agent_case(dispatch,device,"dispatching") or dispatch in entries:
            return {"status":"blocked"}
        config=enrolled_devices().get(device)
        if not isinstance(config,dict) or config.get("type")!="ssh" or config.get("allow_restart") is not True or enrolled_unit(config)!=unit:
            return {"status":"blocked"}
        before=enrolled_service_state(config)
        entry={"id":dispatch,"kind":"bound_service_restart","request":{"selector":device,"operation":"Restart systemd service","unit":unit},"before":before,"enrollment":config,"created":time.time(),"status":"pending"}
        save(entry)
        record(dict(entry))
        return {"id":dispatch,"status":"pending"}

def bound_service_decide(entry,action,source):
    """Only the existing Operations approval boundary may invoke this function."""
    if source!="manual" or action not in ("approve","reject") or entry.get("status")!="pending":
        raise ValueError("Manual pending approval required")
    with LOCK:
        request=entry["request"]
        device,unit,dispatch=request["selector"],request["unit"],entry["id"]
        def stop():
            return executor_stop_active() or not bound_service_agent_case(dispatch,device,"awaiting_approval")
        config=enrolled_devices().get(device)
        if action=="reject":
            entry["status"]="rejected"
        elif not 0<=time.time()-entry["created"]<=600 or stop() or not isinstance(config,dict) or config!=entry["enrollment"] or config.get("allow_restart") is not True or enrolled_unit(config)!=unit:
            entry["status"]="blocked"
        else:
            try:
                before=enrolled_service_state(config)
                if before!=entry["before"]:
                    raise ValueError("State changed")
                store=production_snapshot_store(BASE)
                snapshot=capture_rollback("service:"+device,"manual-restart-evidence-v1",lambda:{"unit":unit,"invocation":before["InvocationID"]},{"unit":unit,"invocation":"new-invocation-required"})
                path=Path(BASE)/"automatic-service.sqlite"
                if not path.exists():
                    fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
                    os.close(fd)
                import stat
                info=path.lstat()
                if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
                    raise ValueError("Untrusted ledger")
                with closing(sqlite3.connect(path)) as db,db:
                    db.execute("BEGIN IMMEDIATE")
                    db.execute("CREATE TABLE IF NOT EXISTS auto_service_claims(dispatch TEXT PRIMARY KEY,device TEXT,unit TEXT,created REAL)")
                    db.execute("CREATE TABLE IF NOT EXISTS repair_transactions(dispatch_id TEXT PRIMARY KEY,state TEXT NOT NULL,updated REAL NOT NULL)")
                    if db.execute("SELECT 1 FROM auto_service_claims c LEFT JOIN repair_transactions t ON t.dispatch_id=c.dispatch WHERE c.dispatch=? OR (c.device=? AND (c.created>? OR t.state IS NULL OR t.state NOT IN ('application_verified','blocked','operator_released')))",(dispatch,device,time.time()-3600)).fetchone():
                        raise ValueError("Existing claim")
                    db.execute("INSERT INTO auto_service_claims VALUES (?,?,?,?)",(dispatch,device,unit,time.time()))
                checks=dict.fromkeys(("registered","parameters_valid","target_authorized","preconditions_passed","verification_available","audit_available","deduplication_acquired","management_access_preserved","attempt_budget_available"),True)
                checks["emergency_stop"]=False
                def apply():
                    entry["status"]="executing"
                    save(entry)
                    record(dict(entry))
                    if stop() or enrolled_devices().get(device)!=config or enrolled_service_state(config)!=before or stop():
                        return False
                    if production_fence_required() or config.get("device_fencing") is not None:
                        return production_service_write(config,device,unit,"restart",dispatch,before,enrolled_ssh)
                    code,_=enrolled_ssh(config,"sudo -n /usr/bin/systemctl restart "+unit)
                    return code==0
                def verify():
                    state=enrolled_service_state(config)
                    return state.get("ActiveState")=="active" and bool(state.get("InvocationID")) and state["InvocationID"]!=before.get("InvocationID")
                status=execute_repair_transaction(path,dispatch,"full",{"kind":"write","rollback_tested":False},checks,apply,verify,stop=stop,admission=lambda: not stop() and 0<=time.time()-entry["created"]<=600,application_verification_required=True,snapshot_store=store,snapshot=snapshot)
                entry["status"]="executed" if status=="process_verified" else "manual_review"
                entry["results"]={"transaction_status":status,"process_verified":status=="process_verified","application_verified":False}
            except Exception:
                entry["status"]="manual_review"
        entry["approval_source"]="manual"
        save(entry)
        record(dict(entry))
        return entry
