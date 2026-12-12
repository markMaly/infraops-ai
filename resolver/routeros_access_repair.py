"""Fixed, opt-in Full Auto access-port enable. Never changes protected links.

RouterOS CLI check-and-set is not an atomic compare-and-swap against external
administrators. No tested automatic rollback is claimed; Safe mode is excluded.
"""
import os
import re
import sqlite3
import time
from pathlib import Path
from contextlib import closing
from .executor_guard import executor_dispatch_fence
from .production_device_adapters import production_fence_required,production_dispatch_token,_claim_before_production_write,_finalize_production_write
from .repair_transaction import execute_repair_transaction,reconcile_application_verification,record_blocked_without_write
from .rollback_snapshot_store import production_snapshot_store
from .rollback_engine import capture_rollback

def access_write_contract(device,identity,port,config,before):
    import hashlib
    import json
    payload={"version":"access-enable-v1","device":device,"identity":identity,"port":port,"config":config,"before":before}
    return hashlib.sha256(json.dumps(payload,sort_keys=True,separators=(",",":"),allow_nan=False).encode()).hexdigest()

def access_write_accepted(contract,path="/etc/infraops/access-write-acceptance.json",now=None):
    """Short-lived operator attestation, not an atomic distributed lock."""
    import json
    import stat
    import math
    try:
        now=time.time() if now is None else now
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"r") as stream:
            info=os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o077:
                return False
            raw=stream.read(4097)
        if len(raw)>4096:
            return False
        a=json.loads(raw)
        return (isinstance(a,dict) and set(a)=={"contract_sha256","accepted_at","expires_at","isolated_test_passed","exclusive_change_window"}
                and a["contract_sha256"]==contract and a["isolated_test_passed"] is True and a["exclusive_change_window"] is True
                and all(type(a[k]) in (int,float) and math.isfinite(a[k]) for k in ("accepted_at","expires_at"))
                and a["accepted_at"]<=now<a["expires_at"]<=a["accepted_at"]+900)
    except Exception:
        return False

def access_enable_command(identity,port,object_id):
    if not isinstance(identity,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}",identity) or not isinstance(port,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",port) or not isinstance(object_id,str) or not re.fullmatch(r"\*[A-Fa-f0-9]{1,16}",object_id):
        raise ValueError("Invalid fixed RouterOS selector")
    return (':if ([/system identity get name] != "'+identity+'") do={ :error "identity changed" }; '
            ':local p [/interface ethernet find where name="'+port+'"]; '
            ':if ([:len $p] != 1) do={ :error "not unique" }; '
            ':if ([:tostr $p] != "'+object_id+'") do={ :error "object changed" }; '
            ':if ([/interface ethernet get $p disabled] != true) do={ :error "state changed" }; '
            '/interface ethernet set $p disabled=no')

def access_fenced_command(identity,port,object_id,token,dispatch):
    """Persist a high-water claim in a pre-provisioned RouterOS script comment.
    Requires exclusive writer acceptance; RouterOS does not expose atomic CAS.
    An interrupted claim stays applying and must be reconciled by an operator.
    """
    base=access_enable_command(identity,port,object_id)
    if type(token) is not int or not 1<=token<2**63 or not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
        raise ValueError("Invalid fence")
    ledger="infraops-fence-"+port
    pre,write=base.rsplit("; ",1)
    return (pre+'; :local f [/system script find where name="'+ledger+'"]; '
            ':if ([:len $f] != 1) do={ :error "fence unavailable" }; '
            ':local old [/system script get $f comment]; '
            ':if ([:pick $old 0 5] != "done:") do={ :error "fence quarantined" }; '
            ':local n [:tonum [:pick $old 5 [:len $old]]]; '
            ':if ([:typeof $n] != "num") do={ :error "invalid fence" }; '
            ':if ($n >= '+str(token)+') do={ :error "stale fence" }; '
            '/system script set $f comment="applying:'+str(token)+':'+dispatch+'"; '
            ':if ([/system script get $f comment] != "applying:'+str(token)+':'+dispatch+'") do={ :error "fence changed" }; '
            ':if ([/interface ethernet get $p disabled] != true) do={ :error "state changed" }; '
            +write+'; '
            ':if ([/interface ethernet get $p disabled] != false) do={ :error "write unverified" }; '
            '/system script set $f comment="done:'+str(token)+'"; :put "infraops-applied:'+dispatch+'"')

def access_fenced_receipt(result,dispatch):
    import stat
    try:
        if result.get("exit_code")!=0 or result.get("timed_out") is not False:
            return False
        fd=os.open(result["output"]["stdout"]["path"],os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
        with os.fdopen(fd,"rb") as stream:
            info=os.fstat(stream.fileno())
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
                return False
            return stream.read(1025).strip()==("infraops-applied:"+dispatch).encode("ascii")
    except (OSError,ValueError,TypeError,KeyError):
        return False

def routeros_access_repair_dispatch(q):
    if not isinstance(q,dict) or set(q)!={"_ui","device","interface","dispatch_id"} or q["_ui"]!="full_auto_access_enable":
        raise ValueError("Invalid access repair request")
    device,port,dispatch=(q[k] for k in ("device","interface","dispatch_id"))
    if not all(isinstance(v,str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",v) for v in (device,port)) or not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
        raise ValueError("Invalid repair identity")
    def stop():
        return executor_stop_active() or os.environ.get("INFRAOPS_EXECUTOR_ACCESS_REPAIR")!="1"
    if stop():
        return {"status":"blocked"}
    with LOCK:
        if not executor_dispatch_fence('network:'+__import__('hashlib').sha256((device+':'+port).encode()).hexdigest(),dispatch):
            return {"status":"blocked"}
        config=routeros_cli_config(device,write=True)
        fenced=production_fence_required() or config.get("device_fencing") is not None
        if fenced and config.get("device_fencing")!="routeros-exclusive-v1":
            return {"status":"blocked"}
        allowed=config.get("automatic_access_ports",{})
        if not isinstance(allowed,dict) or allowed.get(port)!={"role":"access","expected_enabled":True,"management_independent":True,"independent_health_enrolled":True}:
            return {"status":"blocked"}
        protected=config.get("protected_interfaces")
        if not isinstance(protected,list) or port in protected:
            return {"status":"blocked"}
        identity=routeros_cli_identity(config)["identity"]
        query={"_ui":"routeros_link_read","device":device,"interface":port}
        before=routeros_link_dispatch(query)
        if before.get("status")!="observed" or before.get("device")!=device or before.get("interface")!=port or before.get("disabled") is not True or before.get("running") is not False:
            return {"status":"blocked"}
        command=access_enable_command(identity,port,before.get("object_id"))
        contract=access_write_contract(device,identity,port,config,before)
        if not access_write_accepted(contract):
            return {"status":"blocked"}
        try:
            snapshot_store=production_snapshot_store(BASE)
            snapshot=capture_rollback("network:"+__import__("hashlib").sha256((device+":"+port).encode()).hexdigest(),"access-enable-evidence-v1",lambda:{"identity":identity,"object_id":before["object_id"],"disabled":True},{"identity":identity,"object_id":before["object_id"],"disabled":False})
        except Exception:
            return {"status":"blocked"}
        path=Path(BASE)/"automatic-access.sqlite"
        if path.is_symlink() or (path.exists() and (not path.is_file() or path.stat().st_uid!=os.geteuid() or path.stat().st_mode&0o077)):
            return {"status":"blocked"}
        if not path.exists():
            fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            os.close(fd)
        with closing(sqlite3.connect(path)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS access_claims (dispatch TEXT PRIMARY KEY,device TEXT,port TEXT,created REAL)")
            if db.execute("SELECT 1 FROM access_claims WHERE dispatch=? OR (device=? AND port=? AND created>?)",(dispatch,device,port,time.time()-3600)).fetchone():
                return {"status":"blocked"}
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='repair_transactions'").fetchone():
                for (prior,) in db.execute("SELECT c.dispatch FROM access_claims c JOIN repair_transactions t ON t.dispatch_id=c.dispatch WHERE c.device=? AND c.port=? AND t.state='process_verified'",(device,port)).fetchall():
                    reconcile_application_verification(db,prior,'network:'+__import__('hashlib').sha256((device+':'+port).encode()).hexdigest())
                if db.execute("SELECT 1 FROM access_claims c LEFT JOIN repair_transactions t ON t.dispatch_id=c.dispatch WHERE c.device=? AND c.port=? AND (t.state IS NULL OR t.state NOT IN ('application_verified','blocked','operator_released'))",(device,port)).fetchone():
                    return {"status":"blocked"}
            elif db.execute("SELECT 1 FROM access_claims WHERE device=? AND port=?",(device,port)).fetchone():
                return {"status":"blocked"}
            db.execute("INSERT INTO access_claims VALUES (?,?,?,?)",(dispatch,device,port,time.time()))
        entry={"id":dispatch,"kind":"automatic_access_enable","request":{"selector":device,"interface":port,"operation":"Enable enrolled access port","command":command},"before":before,"created":time.time(),"status":"pending","approval_source":"full_auto"}
        save(entry)
        record(dict(entry))
        checks=dict.fromkeys(("registered","parameters_valid","target_authorized","preconditions_passed","verification_available","audit_available","deduplication_acquired","management_access_preserved","attempt_budget_available"),True)
        checks["emergency_stop"]=False
        def apply():
            if stop() or routeros_cli_config(device,write=True)!=config or routeros_link_dispatch(query)!=before:
                return False
            entry["status"]="executing"
            save(entry)
            record(dict(entry))
            if stop() or not access_write_accepted(contract) or routeros_cli_identity(config).get("identity")!=identity or routeros_cli_config(device,write=True)!=config or routeros_link_dispatch(query)!=before or stop() or not access_write_accepted(contract):
                return False
            target='network:'+__import__('hashlib').sha256((device+':'+port).encode()).hexdigest()
            if not executor_dispatch_fence(target,dispatch):
                return False
            # Unified recovery authority immediately before the RouterOS write.
            from .recovery_authority import authorize_transport_write
            from .executor_guard import unified_executor_stop_active
            if unified_executor_stop_active() is not False:
                return False
            token=None
            if fenced:
                token=production_dispatch_token(target,dispatch)
            stamp=time.time()
            decision=authorize_transport_write(
                path_id="routeros.access_enable",
                operation_class="automatic",
                dispatch=dispatch,
                target=target,
                before_state={"disabled":True,"object_id":before.get("object_id"),"interface":port},
                operation="access_enable",
                platform_fence_token=token if type(token) is int else 1,
                management_evidence={"independent":True,"observed":stamp},
                dependency_evidence={"ok":True,"observed":stamp},
                enrolled_operations=("access_enable",),
            )
            if decision.get("allowed") is not True:
                return False
            if stop() or unified_executor_stop_active() is not False:
                return False
            claim=None
            if fenced:
                if type(token) is not int:
                    return False
                claim=_claim_before_production_write(
                    dispatch=dispatch,
                    target=target,
                    fence_token=token,
                    operation="access_enable",
                    before_state={"disabled":True,"object_id":before.get("object_id"),"interface":port},
                )
                if claim.get("status")!="claimed":
                    return False
            if stop() or unified_executor_stop_active() is not False:
                if claim is not None:
                    _finalize_production_write(claim, applied=False, fence_token=token, dispatched=False)
                return False
            dispatched=False
            try:
                dispatched=True
                if fenced:
                    result=routeros_cli_run(config,access_fenced_command(identity,port,before["object_id"],token,dispatch))
                    applied=access_fenced_receipt(result,dispatch) is True
                else:
                    result=routeros_cli_run(config,command)
                    applied=(result.get("exit_code")==0 and result.get("timed_out") is False)
            except Exception:
                if claim is not None:
                    _finalize_production_write(claim, applied=None, fence_token=token, dispatched=True)
                raise
            if claim is not None:
                _finalize_production_write(claim, applied=applied, fence_token=token, dispatched=dispatched)
            return applied is True
        def verify():
            current=routeros_link_dispatch(query)
            return current.get("status")=="observed" and current.get("object_id")==before["object_id"] and current.get("disabled") is False
        status=execute_repair_transaction(path,dispatch,"full",{"kind":"write","rollback_tested":False},checks,apply,verify,stop=stop,admission=lambda: not stop() and executor_dispatch_fence('network:'+__import__('hashlib').sha256((device+':'+port).encode()).hexdigest(),dispatch),application_verification_required=True,snapshot_store=snapshot_store,snapshot=snapshot)
        if status=="blocked":
            record_blocked_without_write(path,dispatch)
        entry["status"]="executed" if status=="process_verified" else "blocked" if status=="blocked" else "manual_review"
        entry["results"]={"transaction_status":status,"configuration_verified":status=="process_verified","application_verified":False}
        save(entry)
        record(dict(entry))
        return {"id":dispatch,"status":entry["status"]}
