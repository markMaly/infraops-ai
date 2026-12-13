"""Fixed host-side maintenance protocol. Helpers are separately installed and accepted.

No alert-provided executable or arguments. The helper is an operator-owned trust
boundary, not an arbitrary command runner. No claims of native QPKG/ACME support
until the corresponding helper has been installed and accepted on that host.
"""
import os
import re
import sqlite3
import time
from pathlib import Path
from contextlib import closing
from .executor_guard import executor_dispatch_fence
from .production_device_adapters import production_fence_required,production_maintenance_write
from .repair_transaction import execute_repair_transaction,reconcile_application_verification,record_blocked_without_write
from .ssh_transport import run_ssh_alias

MAINTENANCE_COMMANDS={
    "plex":"/usr/local/sbin/infraops-plex-recovery",
    "certificate":"/usr/local/sbin/infraops-certificate-renewal",
    "fibaro":"/usr/local/sbin/infraops-fibaro-recovery",
    "wan":"/usr/local/sbin/infraops-wan-recovery",
}

def maintenance_executor_config(device,kind,resource):
    config=enrolled_devices().get(device)
    if not isinstance(config,dict) or config.get("type")!="ssh" or config.get("maintenance_kind")!=kind or config.get("maintenance_resource")!=resource or config.get("maintenance_accepted") is not True or config.get("management_independent") is not True:
        raise ValueError("Maintenance helper not accepted")
    return config

def maintenance_long_ssh(config,kind,resource,command=None):
    # AUD-R3-01 B+C: Paramiko transport (tip also rewrites generated executor). Never /usr/bin/ssh.
    alias=config.get("ssh_alias")
    if kind!="certificate" or not isinstance(alias,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",alias):
        raise ValueError("Invalid renewal SSH binding")
    cmd=command if command is not None else "sudo -n "+MAINTENANCE_COMMANDS["certificate"]+" apply "+resource
    result=run_ssh_alias(Path(BASE)/"ssh-v222.conf",alias,cmd,timeout=210)
    if result.timed_out:
        raise ValueError("SSH command timed out")
    code=255 if result.exit_code is None else int(result.exit_code)
    return code,result.stdout_text[:2000].strip()

def maintenance_helper_state(config,kind,resource):
    code,raw=enrolled_ssh(config,"sudo -n "+MAINTENANCE_COMMANDS[kind]+" status "+resource)
    if code or raw not in ("ready","healthy","blocked"):
        return "unknown"
    return raw

def enrolled_maintenance_dispatch(q):
    if not isinstance(q,dict) or set(q)!={"_ui","device","kind","resource","dispatch_id"} or q["_ui"]!="full_auto_enrolled_maintenance":
        raise ValueError("Invalid maintenance request")
    device,kind,resource,dispatch=(q[k] for k in ("device","kind","resource","dispatch_id"))
    if not isinstance(device,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",device) or not isinstance(kind,str) or kind not in MAINTENANCE_COMMANDS or not isinstance(resource,str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,64}",resource) or not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
        raise ValueError("Invalid maintenance identity")
    def stop():
        return executor_stop_active() or os.environ.get("INFRAOPS_EXECUTOR_MAINTENANCE")!="1" or kind not in os.environ.get("INFRAOPS_EXECUTOR_MAINTENANCE_KINDS","").split(",")
    if stop():
        return {"status":"blocked"}
    with LOCK:
        if not executor_dispatch_fence('maintenance:'+__import__('hashlib').sha256((kind+':'+device+':'+resource).encode()).hexdigest(),dispatch):
            return {"status":"blocked"}
        config=maintenance_executor_config(device,kind,resource)
        if (production_fence_required() or config.get("device_fencing") is not None) and config.get("device_fencing")!="host-helper-v1":
            return {"status":"blocked"}
        if maintenance_helper_state(config,kind,resource)!="ready":
            return {"status":"blocked"}
        path=Path(BASE)/"automatic-maintenance.sqlite"
        if path.is_symlink() or (path.exists() and (not path.is_file() or path.stat().st_uid!=os.geteuid() or path.stat().st_mode&0o077)):
            return {"status":"blocked"}
        if not path.exists():
            os.close(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600))
        with closing(sqlite3.connect(path)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS maintenance_claims(dispatch TEXT PRIMARY KEY,device TEXT,kind TEXT,created REAL)")
            if "resource" not in {r[1] for r in db.execute("PRAGMA table_info(maintenance_claims)")}:
                db.execute("ALTER TABLE maintenance_claims ADD COLUMN resource TEXT")
            if db.execute("SELECT 1 FROM maintenance_claims WHERE dispatch=? OR (device=? AND kind=? AND created>?)",(dispatch,device,kind,time.time()-86400)).fetchone():
                return {"status":"blocked"}
            if db.execute("SELECT 1 FROM sqlite_master WHERE name='repair_transactions' AND type='table'").fetchone():
                for (prior,) in db.execute("SELECT c.dispatch FROM maintenance_claims c JOIN repair_transactions t ON t.dispatch_id=c.dispatch WHERE c.device=? AND c.kind=? AND c.resource=? AND t.state='process_verified'",(device,kind,resource)).fetchall():
                    reconcile_application_verification(db,prior,'maintenance:'+__import__('hashlib').sha256((kind+':'+device+':'+resource).encode()).hexdigest())
                if db.execute("SELECT 1 FROM maintenance_claims c LEFT JOIN repair_transactions t ON t.dispatch_id=c.dispatch WHERE c.device=? AND c.kind=? AND (t.state IS NULL OR t.state NOT IN ('application_verified','blocked','operator_released'))",(device,kind)).fetchone():
                    return {"status":"blocked"}
            elif db.execute("SELECT 1 FROM maintenance_claims WHERE device=? AND kind=?",(device,kind)).fetchone():
                return {"status":"blocked"}
            db.execute("INSERT INTO maintenance_claims(dispatch,device,kind,created,resource) VALUES (?,?,?,?,?)",(dispatch,device,kind,time.time(),resource))
        entry={"id":dispatch,"kind":"automatic_enrolled_maintenance","request":{"selector":device,"maintenance_kind":kind,"resource":resource,"operation":"Run fixed accepted maintenance helper"},"before":{"state":"ready"},"created":time.time(),"status":"pending","approval_source":"full_auto"}
        save(entry)
        record(dict(entry))
        checks=dict.fromkeys(("registered","parameters_valid","target_authorized","preconditions_passed","verification_available","audit_available","deduplication_acquired","management_access_preserved","attempt_budget_available"),True)
        checks["emergency_stop"]=False
        def apply():
            if stop() or maintenance_executor_config(device,kind,resource)!=config or maintenance_helper_state(config,kind,resource)!="ready":
                return False
            entry["status"]="executing"
            save(entry)
            record(dict(entry))
            if stop() or maintenance_executor_config(device,kind,resource)!=config or maintenance_helper_state(config,kind,resource)!="ready" or stop() or not executor_dispatch_fence('maintenance:'+__import__('hashlib').sha256((kind+':'+device+':'+resource).encode()).hexdigest(),dispatch):
                return False
            if production_fence_required() or config.get("device_fencing") is not None:
                ssh=(lambda cfg,command:maintenance_long_ssh(cfg,kind,resource,command)) if kind=="certificate" else enrolled_ssh
                return production_maintenance_write(config,device,kind,resource,dispatch,ssh)
            code,raw=maintenance_long_ssh(config,kind,resource) if kind=="certificate" else enrolled_ssh(config,"sudo -n "+MAINTENANCE_COMMANDS[kind]+" apply "+resource)
            return code==0 and raw=="applied"
        def verify():
            return maintenance_helper_state(config,kind,resource)=="healthy"
        state=execute_repair_transaction(path,dispatch,"full",{"kind":"write","rollback_tested":False},checks,apply,verify,stop=stop,admission=lambda: not stop() and executor_dispatch_fence('maintenance:'+__import__('hashlib').sha256((kind+':'+device+':'+resource).encode()).hexdigest(),dispatch),application_verification_required=True)
        if state=="blocked":
            record_blocked_without_write(path,dispatch)
        entry["status"]="executed" if state=="process_verified" else "blocked" if state=="blocked" else "manual_review"
        entry["results"]={"transaction_status":state,"helper_verified":state=="process_verified","application_verified":False}
        save(entry)
        record(dict(entry))
        return {"id":dispatch,"status":entry["status"]}
