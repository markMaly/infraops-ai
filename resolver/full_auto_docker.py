"""Executor-side fixed Docker start. No shell, restart, removal, or arbitrary image."""
import os
import re
import sqlite3
import time
from pathlib import Path
from contextlib import closing
from .executor_guard import executor_dispatch_fence
from .production_device_adapters import production_fence_required,production_docker_write,forward_step_token_authorized
from .repair_transaction import execute_repair_transaction,reconcile_application_verification,record_blocked_without_write
from .rollback_snapshot_store import production_snapshot_store
from .rollback_engine import capture_rollback

def full_auto_docker_dispatch(q,*,forward=False):
    if not isinstance(q,dict) or set(q)!={"_ui","service","dispatch_id","expected_id"} or q["_ui"]!="full_auto_docker_start":
        raise ValueError("Invalid Docker recovery request")
    service,dispatch=q["service"],q["dispatch_id"]
    if not isinstance(service,str) or service not in (("prometheus","grafana","loki","alloy") if forward else ("alloy","loki","cadvisor","cloudflared")) or not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
        raise ValueError("Invalid container identity")
    expected=q["expected_id"]
    if not isinstance(expected,str) or not re.fullmatch(r"[a-f0-9]{64}",expected):
        raise ValueError("Invalid expected container identity")
    def admitted():
        if forward:
            return forward_step_token_authorized('docker:'+service,dispatch) is True
        return executor_dispatch_fence('docker:'+service,dispatch)
    def stop():
        return executor_stop_active() or (forward and (os.environ.get("INFRAOPS_EXECUTOR_FORWARD_RECOVERY")!="1" or os.environ.get("INFRAOPS_REQUIRE_DEVICE_FENCING")!="1" or service not in os.environ.get("INFRAOPS_FORWARD_ACCEPTED_DOCKER","").split(","))) or os.environ.get("INFRAOPS_EXECUTOR_FULL_AUTO_DOCKER")!="1" or service not in os.environ.get("INFRAOPS_EXECUTOR_DOCKER_SERVICES","").split(",") or (service=="cloudflared" and os.environ.get("INFRAOPS_EXECUTOR_CLOUDFLARED_START")!="1")
    if stop():
        return {"status":"blocked"}
    with LOCK:
        if not admitted():
            return {"status":"blocked"}
        before=monitoring_container(service)
        ident=before.get("id")
        if ident!=expected or not isinstance(ident,str) or not re.fullmatch(r"[a-f0-9]{64}",ident) or before.get("service")!=service or before.get("running") is not False or before.get("status")!="exited":
            return {"status":"blocked"}
        try:
            snapshot_store=production_snapshot_store(BASE)
            snapshot=capture_rollback("docker:"+service,"docker-start-evidence-v1",lambda:{"id":ident,"running":False},{"id":ident,"running":True})
        except Exception:
            return {"status":"blocked"}
        path=Path(BASE)/"automatic-docker.sqlite"
        if path.is_symlink() or (path.exists() and (not path.is_file() or path.stat().st_uid!=os.geteuid() or path.stat().st_mode&0o077)):
            return {"status":"blocked"}
        if not path.exists():
            fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            os.close(fd)
        with closing(sqlite3.connect(path)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS docker_claims (dispatch TEXT PRIMARY KEY,service TEXT,created REAL)")
            if db.execute("SELECT 1 FROM docker_claims WHERE dispatch=? OR (service=? AND created>?)",(dispatch,service,time.time()-3600)).fetchone():
                return {"status":"blocked"}
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='repair_transactions'").fetchone():
                for (prior,) in db.execute("SELECT c.dispatch FROM docker_claims c JOIN repair_transactions t ON t.dispatch_id=c.dispatch WHERE c.service=? AND t.state='process_verified'",(service,)).fetchall():
                    reconcile_application_verification(db,prior,'docker:'+service)
                if db.execute("SELECT 1 FROM docker_claims c LEFT JOIN repair_transactions t ON t.dispatch_id=c.dispatch WHERE c.service=? AND (t.state IS NULL OR t.state NOT IN ('application_verified','blocked','operator_released'))",(service,)).fetchone():
                    return {"status":"blocked"}
            elif db.execute("SELECT 1 FROM docker_claims WHERE service=?",(service,)).fetchone():
                return {"status":"blocked"}
            db.execute("INSERT INTO docker_claims VALUES (?,?,?)",(dispatch,service,time.time()))
        entry={"id":dispatch,"kind":"automatic_docker_start","request":{"selector":service,"operation":"Start stopped container"},"before":{"id":ident,"status":"exited","running":False},"created":time.time(),"status":"pending","approval_source":"full_auto"}
        save(entry)
        record(dict(entry))
        checks=dict.fromkeys(("registered","parameters_valid","target_authorized","preconditions_passed","verification_available","audit_available","deduplication_acquired","management_access_preserved","attempt_budget_available"),True)
        checks["emergency_stop"]=False
        def apply():
            current=monitoring_container(service)
            if current.get("id")!=ident or current.get("running") is not False or current.get("status")!="exited" or stop():
                return False
            entry["status"]="executing"
            save(entry)
            record(dict(entry))
            current=monitoring_container(service)
            if current.get("id")!=ident or current.get("service")!=service or current.get("running") is not False or current.get("status")!="exited" or stop():
                return False
            if not admitted():
                return False
            if forward or production_fence_required():
                return production_docker_write(service,ident,dispatch,forward=forward)
            # Unfenced apply must not report success on a silent no-op. Require the
            # enrolled identity to be running immediately after start; verify() rechecks.
            # Transport/timeout errors propagate for manual_review quarantine.
            docker_alloy("start",ident)
            after=monitoring_container(service)
            return after.get("id")==ident and after.get("service")==service and after.get("running") is True
        def verify():
            current=monitoring_container(service)
            return current.get("id")==ident and current.get("running") is True
        status=execute_repair_transaction(path,dispatch,"full",{"kind":"write","rollback_tested":False},checks,apply,verify,stop=stop,admission=lambda: not stop() and admitted(),application_verification_required=True,snapshot_store=snapshot_store,snapshot=snapshot)
        if status=="blocked":
            record_blocked_without_write(path,dispatch)
        entry["status"]="executed" if status=="process_verified" else "blocked" if status=="blocked" else "manual_review"
        entry["results"]={"transaction_status":status,"process_verified":status=="process_verified","application_verified":False}
        save(entry)
        record(dict(entry))
        return {"id":dispatch,"status":entry["status"]}
