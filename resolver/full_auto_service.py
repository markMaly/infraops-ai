"""Executor-side opt-in start of a stopped, explicitly enrolled systemd unit.

No remote command from an alert or model is accepted. A start is not a restart
of a running service. The executor has its own private authorization switch.
The agent must separately verify application health after the operation.
"""
import os
import re
import sqlite3
import time
from pathlib import Path
from contextlib import closing
from .auto_policy import authorize_auto_write
from .production_device_adapters import production_fence_required,production_service_write,forward_step_token_authorized
from .executor_guard import executor_dispatch_fence
from .repair_transaction import execute_repair_transaction,reconcile_application_verification,record_blocked_without_write
from .rollback_snapshot_store import production_snapshot_store
from .rollback_engine import capture_rollback

def full_auto_service_dispatch(q,*,forward=False):
    if not isinstance(q,dict) or set(q)!={"_ui","device","dispatch_id","expected_unit"} or q["_ui"]!="full_auto_service_start":
        raise ValueError("Invalid automatic service request")
    device,dispatch=q["device"],q["dispatch_id"]
    if not isinstance(device,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",device) or not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
        raise ValueError("Invalid automatic service identity")
    def admitted():
        if forward:
            return forward_step_token_authorized('service:'+device,dispatch) is True
        return executor_dispatch_fence('service:'+device,dispatch)
    if os.environ.get("INFRAOPS_EXECUTOR_FULL_AUTO_SERVICE")!="1" or executor_stop_active():
        return {"status":"blocked"}
    with LOCK:
        if not admitted():
            return {"status":"blocked"}
        config=enrolled_devices().get(device)
        if not isinstance(config,dict) or config.get("type")!="ssh" or config.get("allow_auto_start") is not True or config.get("independent_health_enrolled") is not True or config.get("management_independent") is not True:
            return {"status":"blocked"}
        unit=enrolled_unit(config)
        if not isinstance(q["expected_unit"],str) or q["expected_unit"]!=unit:
            return {"status":"blocked"}
        before=enrolled_service_state(config)
        if before.get("ActiveState") not in ("failed","inactive"):
            return {"status":"blocked"}
        try:
            snapshot_store=production_snapshot_store(BASE)
            snapshot=capture_rollback("service:"+device,"systemd-start-evidence-v1",lambda:{"unit":unit,"active_state":before["ActiveState"]},{"unit":unit,"active_state":"active"})
        except Exception:
            return {"status":"blocked"}
        # Separate durable executor ledger; one start per target per hour.
        path=Path(BASE)/"automatic-service.sqlite"
        if path.is_symlink() or (path.exists() and (not path.is_file() or path.stat().st_uid!=os.geteuid() or path.stat().st_mode&0o077)):
            return {"status":"blocked"}
        if not path.exists():
            fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            os.close(fd)
        with closing(sqlite3.connect(path)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS auto_service_claims (dispatch TEXT PRIMARY KEY,device TEXT,unit TEXT,created REAL)")
            if db.execute("SELECT 1 FROM auto_service_claims WHERE dispatch=? OR (device=? AND unit=? AND created>?)",(dispatch,device,unit,time.time()-3600)).fetchone():
                return {"status":"blocked"}
            # A previous ambiguous transaction blocks the target indefinitely until operator reconciliation.
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='repair_transactions'").fetchone():
                for (prior,) in db.execute("SELECT c.dispatch FROM auto_service_claims c JOIN repair_transactions t ON t.dispatch_id=c.dispatch WHERE c.device=? AND c.unit=? AND t.state='process_verified'",(device,unit)).fetchall():
                    reconcile_application_verification(db,prior,'service:'+device)
                if db.execute("SELECT 1 FROM auto_service_claims c LEFT JOIN repair_transactions t ON t.dispatch_id=c.dispatch WHERE c.device=? AND c.unit=? AND (t.state IS NULL OR t.state NOT IN ('application_verified','blocked','operator_released'))",(device,unit)).fetchone():
                    return {"status":"blocked"}
            elif db.execute("SELECT 1 FROM auto_service_claims WHERE device=? AND unit=?",(device,unit)).fetchone():
                return {"status":"blocked"}
            db.execute("INSERT INTO auto_service_claims VALUES (?,?,?,?)",(dispatch,device,unit,time.time()))
        entry={"id":dispatch,"kind":"automatic_service_start","request":{"selector":device,"operation":"Start stopped systemd service","unit":unit},"before":{"ActiveState":before.get("ActiveState"),"InvocationID":before.get("InvocationID")},"created":time.time(),"status":"pending","approval_source":"full_auto"}
        save(entry)
        record(dict(entry))
        checks=dict.fromkeys(("registered","parameters_valid","target_authorized","preconditions_passed","verification_available","audit_available","deduplication_acquired","management_access_preserved","attempt_budget_available"),True)
        checks["emergency_stop"]=False
        def stop():
            return (executor_stop_active()
                    or (forward and (os.environ.get("INFRAOPS_EXECUTOR_FORWARD_RECOVERY")!="1"
                                    or os.environ.get("INFRAOPS_REQUIRE_DEVICE_FENCING")!="1"
                                    or device not in os.environ.get("INFRAOPS_FORWARD_ACCEPTED_SERVICES","").split(",")))
                    or os.environ.get("INFRAOPS_EXECUTOR_FULL_AUTO_SERVICE")!="1")
        def verify():
            state=enrolled_service_state(config)
            return state.get("ActiveState")=="active" and bool(state.get("InvocationID")) and state["InvocationID"]!=before.get("InvocationID")
        def independent_observe():
            state=enrolled_service_state(config)
            if state.get("ActiveState")=="active" and bool(state.get("InvocationID")) and state["InvocationID"]!=before.get("InvocationID"):
                return state
            return {"ok": False, "ActiveState": state.get("ActiveState"), "InvocationID": state.get("InvocationID")}
        def apply():
            if enrolled_devices().get(device)!=config or enrolled_service_state(config)!=before or stop():
                return False
            entry["status"]="executing"
            save(entry)
            record(dict(entry))
            # Audit persistence and remote observation can take time. Revalidate
            # immediately before issuing the fixed write, not just before audit.
            if stop() or enrolled_devices().get(device)!=config or enrolled_service_state(config)!=before or stop():
                return False
            if not admitted():
                return False
            if forward or production_fence_required() or config.get("device_fencing") is not None:
                return production_service_write(
                    config,device,unit,"start",dispatch,before,enrolled_ssh,forward=forward,verify=independent_observe
                )
            code,_=enrolled_ssh(config,"sudo -n /usr/bin/systemctl start "+unit)
            return code==0
        status=execute_repair_transaction(path,dispatch,"full",{"kind":"write","rollback_tested":False},checks,apply,verify,stop=stop,admission=lambda: not stop() and admitted(),application_verification_required=True,snapshot_store=snapshot_store,snapshot=snapshot)
        if status=="blocked":
            record_blocked_without_write(path,dispatch)
        entry["status"]="executed" if status=="process_verified" else "blocked" if status=="blocked" else "manual_review"
        entry["results"]={"transaction_status":status,"process_verified":status=="process_verified","application_verified":False}
        save(entry)
        record(dict(entry))
        return {"id":dispatch,"status":entry["status"]}
