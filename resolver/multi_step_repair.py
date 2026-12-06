"""Offline-tested executor contract for bounded compensating transactions.

Only trusted registered callbacks are accepted. No production adapters are
registered here. Ambiguous execution or verification stops all compensation.
"""
import hashlib
import json
import re
import sqlite3
import time
from contextlib import closing
from .auto_policy import authorize_auto_write
from .executor_guard import trusted_agent_database
from .rollback_engine import capture_rollback, canonical_state, guarded_rollback

def multi_step_repair(database,plan_id,steps,registry,store,stop):
    if not isinstance(plan_id,str) or not re.fullmatch(r"[a-f0-9]{64}",plan_id) or not isinstance(steps,list) or not 1<=len(steps)<=4 or not all(isinstance(s,str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}",s) for s in steps) or len(set(steps))!=len(steps):
        raise ValueError("Invalid multi-step plan")
    if not callable(stop) or stop() is not False:
        return "blocked"
    # A compiled dependency graph is part of the runbook contract.
    # Reject missing dependencies, cycles and incorrect ordering before claiming.
    seen=set()
    for key in steps:
        adapter=registry.get(key)
        if not isinstance(adapter,dict):
            return "blocked"
        dependencies=adapter.get("depends_on",[])
        if not isinstance(dependencies,list) or not all(isinstance(d,str) for d in dependencies) or len(set(dependencies))!=len(dependencies) or not set(dependencies)<=seen:
            return "blocked"
        seen.add(key)
    adapters=[]
    targets=set()
    for key in steps:
        adapter=registry.get(key)
        if not isinstance(adapter,dict) or adapter.get("rollback_tested") is not True:
            return "blocked"
        if not all(callable(adapter.get(k)) for k in ("read","compare_apply","compare_restore","verify","verify_restore","checks")):
            return "blocked"
        target,version=adapter.get("target"),adapter.get("version")
        if not isinstance(target,str) or not target or len(target)>128 or target in targets or not isinstance(version,str) or not version or len(version)>128:
            return "blocked"
        targets.add(target)
        # Freeze the registered callback references for this plan.
        adapters.append(dict(adapter))
    encoded=json.dumps([(key,a["target"],a["version"]) for key,a in zip(steps,adapters)],separators=(",",":"))
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS multi_repair_plans (id TEXT PRIMARY KEY,manifest TEXT,state TEXT,updated REAL)")
        db.execute("CREATE TABLE IF NOT EXISTS multi_repair_events (seq INTEGER PRIMARY KEY,plan_id TEXT,step INTEGER,state TEXT,observed REAL)")
        db.execute("CREATE TABLE IF NOT EXISTS multi_repair_targets (target TEXT PRIMARY KEY,plan_id TEXT)")
        if db.execute("SELECT 1 FROM multi_repair_plans WHERE id=?",(plan_id,)).fetchone():
            return "duplicate"
        if any(db.execute("SELECT 1 FROM multi_repair_targets WHERE target=?",(t,)).fetchone() for t in targets):
            return "target_reserved"
        stamp=time.time()
        db.execute("INSERT INTO multi_repair_plans VALUES (?,?,?,?)",(plan_id,encoded,"claimed",stamp))
        db.execute("INSERT INTO multi_repair_events(plan_id,step,state,observed) VALUES (?,-1,'claimed',?)",(plan_id,stamp))
        db.executemany("INSERT INTO multi_repair_targets VALUES (?,?)",[(t,plan_id) for t in sorted(targets)])
    previous="claimed"
    def persist(index,state,terminal=False,release=False):
        nonlocal previous
        with closing(sqlite3.connect(database)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            stamp=time.time()
            db.execute("INSERT INTO multi_repair_events(plan_id,step,state,observed) VALUES (?,?,?,?)",(plan_id,index,state,stamp))
            changed=db.execute("UPDATE multi_repair_plans SET state=?,updated=? WHERE id=? AND state=?",(state,stamp,plan_id,previous)).rowcount
            if changed!=1:
                raise RuntimeError("Multi-step plan state changed")
            owned={row[0] for row in db.execute("SELECT target FROM multi_repair_targets WHERE plan_id=?",(plan_id,))}
            if owned!=targets:
                raise RuntimeError("Multi-step reservation changed")
            if terminal and release:
                db.execute("DELETE FROM multi_repair_targets WHERE plan_id=?",(plan_id,))
        previous=state
        return state
    applied=[]
    def compensate(index):
        for i,adapter,snapshot in reversed(applied):
            try:
                if stop() is not False:
                    return persist(i,"rollback_blocked",True)
                persist(i,"rolling_back")
                dispatch=hashlib.sha256((plan_id+":"+str(i)).encode()).hexdigest()
                baseline=store.load(dispatch,snapshot.target,snapshot.adapter_version)
                if baseline!=snapshot:
                    return persist(i,"rollback_unverified",True)
                def rollback_stop():
                    if stop() is not False:
                        return True
                    current=dict(adapter["checks"]())
                    current["rollback_ready"]=True
                    return not authorize_auto_write("safe",{"kind":"write","rollback_tested":True},current)[0] or stop() is not False
                if rollback_stop():
                    return persist(i,"rollback_blocked",True)
                result=guarded_rollback(baseline,adapter["target"],adapter["version"],adapter["read"],adapter["compare_restore"],rollback_stop)
                if result not in ("rolled_back","already_restored") or adapter["verify_restore"]() is not True:
                    return persist(i,"rollback_unverified",True)
                persist(i,"step_restored")
            except Exception:
                return persist(i,"rollback_uncertain",True)
        # A later compensation can invalidate an earlier restored dependency.
        for i,adapter,snapshot in applied:
            try:
                if canonical_state(adapter["read"]())!=snapshot.before or adapter["verify_restore"]() is not True:
                    return persist(i,"rollback_unverified",True)
            except Exception:
                return persist(i,"rollback_unverified",True)
        return persist(index,"rolled_back" if applied else "blocked",True,True)
    for i,adapter in enumerate(adapters):
        # Preflight and authenticated baseline precede each write. Failure before
        # any new write may compensate previously verified steps.
        try:
            if stop() is not False:
                return persist(i,"stopped",True,not applied)
            checks=dict(adapter["checks"]())
            checks["rollback_ready"]=True
            if not authorize_auto_write("safe",{"kind":"write","rollback_tested":True},checks)[0]:
                return compensate(i)
            snapshot=capture_rollback(adapter["target"],adapter["version"],adapter["read"],adapter["desired"])
            dispatch=hashlib.sha256((plan_id+":"+str(i)).encode()).hexdigest()
            store.save(dispatch,snapshot)
            if store.load(dispatch,snapshot.target,snapshot.adapter_version)!=snapshot:
                return compensate(i)
            if canonical_state(adapter["read"]())!=snapshot.before:
                return compensate(i)
        except Exception:
            return compensate(i)
        if stop() is not False:
            return persist(i,"stopped",True,not applied)
        persist(i,"applying")
        try:
            # Recheck after the durable write boundary, before touching the target.
            if stop() is not False:
                return persist(i,"stopped",True,not applied)
            if canonical_state(adapter["read"]())!=snapshot.before:
                return persist(i,"precondition_changed",True)
            if store.load(dispatch,snapshot.target,snapshot.adapter_version)!=snapshot:
                return persist(i,"precondition_changed",True)
            # Authorization may have changed since preflight while the durable
            # journal and snapshot were being written.
            live_checks=dict(adapter["checks"]())
            live_checks["rollback_ready"]=True
            if not authorize_auto_write("safe",{"kind":"write","rollback_tested":True},live_checks)[0] or stop() is not False:
                return persist(i,"precondition_changed",True)
            if adapter["compare_apply"](json.loads(snapshot.before),json.loads(snapshot.expected_after)) is not True:
                return persist(i,"write_uncertain",True)
        except Exception:
            return persist(i,"write_uncertain",True)
        applied.append((i,adapter,snapshot))
        persist(i,"verifying")
        try:
            # State drift is ambiguous, not permission to overwrite.
            if canonical_state(adapter["read"]())!=snapshot.expected_after:
                return persist(i,"verification_unknown",True)
            verified=adapter["verify"]()
        except Exception:
            return persist(i,"verification_unknown",True)
        if verified is False:
            return compensate(i)
        if verified is not True:
            return persist(i,"verification_unknown",True)
        persist(i,"step_verified")
    # Earlier steps may have become unhealthy while subsequent steps ran.
    # Require final verification of all targets before releasing the reservations.
    for i,adapter,snapshot in applied:
        try:
            if canonical_state(adapter["read"]())!=snapshot.expected_after:
                return persist(i,"verification_unknown",True)
            verified=adapter["verify"]()
        except Exception:
            return persist(i,"verification_unknown",True)
        if verified is False:
            return compensate(i)
        if verified is not True:
            return persist(i,"verification_unknown",True)
    return persist(len(adapters),"verified",True,True)

def multi_repair_inventory(database):
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='multi_repair_plans'").fetchone():
            return []
        rows=db.execute("SELECT id,state,updated FROM multi_repair_plans ORDER BY updated DESC LIMIT 100").fetchall()
        return [{"plan_id":i,"state":s,"updated":t,"requires_review":s not in ("verified","rolled_back","blocked"),"automatic_replay":False} for i,s,t in rows]


# Compiled registrations only. Configuration, AI output and RPC requests cannot
# register callbacks or establish device acceptance.
PRODUCTION_MULTI_STEP_PLANS = {}


def production_multi_dispatch_bound(name,dispatch,contract):
    """Require the exact trusted agent incident binding, not merely an RPC ID."""
    import os
    from pathlib import Path
    try:
        if not isinstance(contract,str) or not re.fullmatch(r"[a-f0-9]{64}",contract):
            return False
        path=Path(os.environ.get("INFRAOPS_AGENT_STOP_DATABASE",""))
        if not trusted_agent_database(path):
            return False
        with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=1)) as db:
            db.execute("BEGIN")
            row=db.execute("SELECT data FROM resolver_settings WHERE id=1").fetchone()
            if not row:
                return False
            settings=json.loads(row[0])
            if settings.get("emergency_stop") is not False or settings.get("auto_mode") not in ("safe","full"):
                return False
            rows=db.execute("""SELECT c.phase,c.grafana,c.operation,c.attempts
                FROM resolver_journal j JOIN resolver_cases c ON c.id=j.incident
                AND c.generation=json_extract(j.data,'$.generation')
                JOIN recovery_multi_gate g ON g.slot=1 AND g.incident=c.id AND g.generation=c.generation
                AND g.plan_id=json_extract(j.data,'$.plan_id')
                WHERE j.phase='multi_repair_dispatch'
                AND json_extract(j.data,'$.plan_id')=?
                AND json_extract(j.data,'$.plan')=?
                AND json_extract(j.data,'$.contract_sha256')=? LIMIT 2""",(dispatch,name,contract)).fetchall()
            if rows!=[("dispatching","firing",None,1)]:
                return False
            # Until shared multi-target reservations exist, isolate every
            # multi-step plan from all single-target writes and quarantines.
            if db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_sequences'").fetchone() and db.execute("SELECT 1 FROM recovery_sequences WHERE state NOT IN ('completed','blocked') LIMIT 1").fetchone():
                return False
            if db.execute("SELECT 1 FROM recovery_reservations LIMIT 1").fetchone():
                return False
            return True
    except Exception:
        return False


def production_multi_repair_dispatch(q):
    """Fixed-plan executor boundary; disabled until concrete adapters are accepted."""
    import os
    from pathlib import Path
    if not isinstance(q,dict) or set(q)!={"_ui","plan","dispatch"} or q["_ui"]!="multi_repair":
        raise ValueError("Invalid multi-repair request")
    name,dispatch=q["plan"],q["dispatch"]
    if not isinstance(name,str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}",name) or not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
        raise ValueError("Invalid multi-repair identity")
    if os.environ.get("INFRAOPS_EXECUTOR_MULTI_REPAIR")!="1":
        return {"status":"blocked","automatic_replay":False}
    with LOCK:
        if executor_stop_active() is not False:
            return {"status":"blocked","automatic_replay":False}
        plan=PRODUCTION_MULTI_STEP_PLANS.get(name)
        if plan is None:
            return {"status":"not_enrolled","automatic_replay":False}
        contract=plan.get("contract_sha256")
        if not production_multi_dispatch_bound(name,dispatch,contract):
            return {"status":"blocked","automatic_replay":False}
        # A reviewed compiled plan must supply a cross-writer exclusion contract.
        # The local multi-plan reservation alone does not cover legacy writes.
        # Each dispatch needs fresh generation-bound callbacks, not a reused baseline.
        try:
            if not callable(plan.get("exclusive")) or plan["exclusive"]() is not True:
                return {"status":"blocked","automatic_replay":False}
            steps=list(plan["steps"])
            manifest=plan["acceptance_manifest"]
            if not 1<=len(steps)<=4 or len(set(steps))!=len(steps) or set(manifest)!=set(steps) or not all(production_rollback_ready(*manifest[k]) for k in steps):
                return {"status":"blocked","automatic_replay":False}
            accepted={k:tuple(manifest[k]) for k in steps}
            registry=plan["build"](dispatch)
            if set(registry)!=set(steps) or any((registry[k]["target"],registry[k]["version"])!=accepted[k] for k in steps):
                return {"status":"blocked","automatic_replay":False}
        except Exception:
            return {"status":"blocked","automatic_replay":False}
        def stop():
            try:
                return os.environ.get("INFRAOPS_EXECUTOR_MULTI_REPAIR")!="1" or executor_stop_active() is not False or not production_multi_dispatch_bound(name,dispatch,contract) or plan["exclusive"]() is not True or any(tuple(plan["acceptance_manifest"][k])!=accepted[k] or (registry[k]["target"],registry[k]["version"])!=accepted[k] or not production_rollback_ready(*accepted[k]) for k in steps)
            except Exception:
                return True
        database=Path(BASE)/"automatic-multi-repair.sqlite"
        import stat
        try:
            fd=os.open(database,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
            os.close(fd)
        except FileExistsError:
            pass
        info=database.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077 or info.st_nlink!=1:
            return {"status":"blocked","automatic_replay":False}
        # Store factory belongs exclusively to compiled adapter registration.
        store=plan["store"](database)
        status=multi_step_repair(database,dispatch,steps,registry,store,stop)
        return {"status":status,"automatic_replay":False}


def production_multi_repair_inventory(q):
    """Read-only inventory of existing multi-step plans; never release claims."""
    import os
    import stat
    from pathlib import Path
    if q!={"_ui":"multi_repair_inventory"}:
        raise ValueError("Invalid multi-repair inventory request")
    with LOCK:
        path=Path(BASE)/"automatic-multi-repair.sqlite"
        try:
            info=path.lstat()
        except FileNotFoundError:
            return {"plans":[],"authority":"none"}
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
            return {"status":"untrusted","authority":"none"}
        return {"plans":multi_repair_inventory(path),"authority":"none"}


def reconcile_multi_repair(database,plan_id,registry,store,quiescent):
    """Observe an interrupted plan without replay, compensation or release."""
    if not isinstance(plan_id,str) or not re.fullmatch(r"[a-f0-9]{64}",plan_id):
        raise ValueError("Invalid plan identity")
    def result(status,steps=None):
        return {"status":status,"steps":steps or [],"automatic_replay":False,"requires_operator_review":True}
    try:
        if quiescent() is not True:
            return result("executor_not_quiescent")
        with closing(sqlite3.connect(database)) as db:
            db.execute("BEGIN")
            row=db.execute("SELECT manifest,state,updated FROM multi_repair_plans WHERE id=?",(plan_id,)).fetchone()
            if row is None or row[1] in ("verified","rolled_back","blocked"):
                return result("not_pending")
            manifest=json.loads(row[0])
            owned={r[0] for r in db.execute("SELECT target FROM multi_repair_targets WHERE plan_id=?",(plan_id,))}
            if not isinstance(manifest,list) or not 1<=len(manifest)<=4 or any(not isinstance(m,list) or len(m)!=3 or not all(isinstance(v,str) and 0<len(v)<=128 for v in m) for m in manifest):
                return result("manifest_invalid")
            if owned!={m[1] for m in manifest} or len(owned)!=len(manifest):
                return result("reservation_changed")
        observations=[]
        for i,(key,target,version) in enumerate(manifest):
            observation="evidence_unavailable"
            try:
                adapter=registry[key]
                if adapter["target"]!=target or adapter["version"]!=version:
                    raise ValueError("Adapter identity changed")
                dispatch=hashlib.sha256((plan_id+":"+str(i)).encode()).hexdigest()
                snapshot=store.load(dispatch,target,version)
                current=canonical_state(adapter["read"]())
                observation="original_state_observed" if current==snapshot.before else "desired_state_observed" if current==snapshot.expected_after else "conflicting_state_observed"
            except Exception:
                pass
            observations.append({"step":i,"target":target,"observation":observation})
        with closing(sqlite3.connect(database)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            if quiescent() is not True:
                return result("executor_not_quiescent")
            if db.execute("SELECT manifest,state,updated FROM multi_repair_plans WHERE id=?",(plan_id,)).fetchone()!=row or {r[0] for r in db.execute("SELECT target FROM multi_repair_targets WHERE plan_id=?",(plan_id,))}!=owned:
                return result("transaction_changed")
            encoded=json.dumps(observations,sort_keys=True,separators=(",",":"))
            db.execute("CREATE TABLE IF NOT EXISTS multi_repair_reconciliation (seq INTEGER PRIMARY KEY,plan_id TEXT,phase TEXT,version REAL,observations TEXT,observed REAL)")
            prior=db.execute("SELECT phase,version,observations FROM multi_repair_reconciliation WHERE plan_id=? ORDER BY seq DESC LIMIT 1",(plan_id,)).fetchone()
            if prior!=(row[1],row[2],encoded):
                db.execute("INSERT INTO multi_repair_reconciliation(plan_id,phase,version,observations,observed) VALUES (?,?,?,?,?)",(plan_id,row[1],row[2],encoded,time.time()))
        return result("observed",observations)
    except Exception:
        return result("evidence_unavailable")


def multi_repair_audit(database,plan_id):
    """Bounded read-only projection of the durable plan journal; no snapshots."""
    if not isinstance(plan_id,str) or not re.fullmatch(r"[a-f0-9]{64}",plan_id):
        raise ValueError("Invalid plan identity")
    from pathlib import Path
    with closing(sqlite3.connect(Path(database).absolute().as_uri()+"?mode=ro",uri=True,timeout=1)) as db:
        db.execute("BEGIN")
        row=db.execute("SELECT state,updated FROM multi_repair_plans WHERE id=?",(plan_id,)).fetchone()
        if row is None:
            return None
        events=db.execute("SELECT seq,step,state,observed FROM multi_repair_events WHERE plan_id=? ORDER BY seq LIMIT 129",(plan_id,)).fetchall()
        if len(events)>128:
            raise ValueError("Plan journal exceeds bound")
        return {"plan_id":plan_id,"state":row[0],"updated":row[1],
                "events":[dict(zip(("seq","step","state","observed"),e)) for e in events],
                "automatic_replay":False,"authority":"none"}

def production_multi_repair_audit(q):
    import os
    import stat
    from pathlib import Path
    if not isinstance(q,dict) or set(q)!={"_ui","plan_id"} or q["_ui"]!="multi_repair_audit":
        raise ValueError("Invalid audit request")
    with LOCK:
        path=Path(BASE)/"automatic-multi-repair.sqlite"
        try:
            info=path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077 or info.st_nlink!=1:
                return {"status":"unavailable"}
            audit=multi_repair_audit(path,q["plan_id"])
            return {"status":"observed","audit":audit} if audit else {"status":"not_found"}
        except (OSError,ValueError,sqlite3.Error):
            return {"status":"unavailable"}


def production_multi_reconcile_dispatch(q):
    """Observe a quarantined plan using a separately compiled read-only factory."""
    import os
    import stat
    from pathlib import Path
    if not isinstance(q,dict) or set(q)!={"_ui","plan_id"} or q["_ui"]!="multi_repair_reconcile":
        raise ValueError("Invalid reconciliation request")
    ident=q["plan_id"]
    if not isinstance(ident,str) or not re.fullmatch(r"[a-f0-9]{64}",ident):
        raise ValueError("Invalid plan identity")
    def reply(status,steps=None):
        return {"plan_id":ident,"status":status,"steps":steps or [],
                "automatic_replay":False,"requires_operator_review":True}
    if os.environ.get("INFRAOPS_EXECUTOR_MULTI_RECONCILE")!="1":
        return reply("disabled")
    with LOCK:
        try:
            agent=Path(os.environ.get("INFRAOPS_AGENT_STOP_DATABASE",""))
            if not trusted_agent_database(agent):
                return reply("evidence_unavailable")
            def binding():
                with closing(sqlite3.connect(agent.as_uri()+"?mode=ro",uri=True,timeout=1)) as db:
                    rows=db.execute("""SELECT json_extract(j.data,'$.plan'),json_extract(j.data,'$.contract_sha256')
                        FROM resolver_journal j JOIN recovery_multi_gate g ON g.slot=1
                        AND g.incident=j.incident AND g.generation=json_extract(j.data,'$.generation')
                        AND g.plan_id=json_extract(j.data,'$.plan_id')
                        WHERE j.phase='multi_repair_dispatch' AND g.plan_id=? LIMIT 2""",(ident,)).fetchall()
                    return rows[0] if len(rows)==1 else None
            bound=binding()
            if not bound:
                return reply("not_bound")
            name,contract=bound
            plan=PRODUCTION_MULTI_STEP_PLANS.get(name)
            if not isinstance(plan,dict) or plan.get("contract_sha256")!=contract or not callable(plan.get("reconcile_readers")):
                return reply("not_enrolled")
            path=Path(BASE)/"automatic-multi-repair.sqlite"
            info=path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077 or info.st_nlink!=1:
                return reply("evidence_unavailable")
            # Do not rebuild forward adapters, capture new baselines, or provision
            # resources during reconciliation. The compiled factory supplies reads only.
            readers=plan["reconcile_readers"](ident)
            store=plan["store"](path)
            def quiescent():
                return (os.environ.get("INFRAOPS_EXECUTOR_MULTI_RECONCILE")=="1"
                        and binding()==bound and plan["exclusive"]() is True)
            result=reconcile_multi_repair(path,ident,readers,store,quiescent)
            return reply(result["status"],[{"step":s["step"],"observation":s["observation"]} for s in result["steps"]])
        except Exception:
            return reply("evidence_unavailable")


def production_multi_readiness(q):
    """Report compiled enrollment and live acceptance without dispatch authority."""
    import os
    if not isinstance(q,dict) or set(q)!={"_ui","plan","contract_sha256"} or q["_ui"]!="multi_repair_readiness":
        raise ValueError("Invalid readiness request")
    name,contract=q["plan"],q["contract_sha256"]
    if not isinstance(name,str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}",name) or not isinstance(contract,str) or not re.fullmatch(r"[a-f0-9]{64}",contract):
        raise ValueError("Invalid contract identity")
    def reply(status):
        return {"status":status,"plan":name,"contract_sha256":contract,"authority":"none"}
    if os.environ.get("INFRAOPS_EXECUTOR_MULTI_REPAIR")!="1":
        return reply("disabled")
    with LOCK:
        try:
            if executor_stop_active() is not False:
                return reply("blocked")
            plan=PRODUCTION_MULTI_STEP_PLANS.get(name)
            if not isinstance(plan,dict) or plan.get("contract_sha256")!=contract:
                return reply("not_enrolled")
            # Readiness is distinct from build(), which may capture a baseline.
            # A compiled manifest must enumerate every target and adapter version.
            manifest=plan.get("acceptance_manifest")
            steps=plan.get("steps")
            if not isinstance(steps,(tuple,list)) or not 1<=len(steps)<=4 or len(set(steps))!=len(steps) or not isinstance(manifest,dict) or set(manifest)!=set(steps):
                return reply("blocked")
            if not all(isinstance(manifest[k],(tuple,list)) and len(manifest[k])==2 and all(isinstance(x,str) and 0<len(x)<=128 for x in manifest[k]) for k in steps):
                return reply("blocked")
            if len({manifest[k][0] for k in steps})!=len(steps):
                return reply("blocked")
            if not all(callable(plan.get(k)) for k in ("exclusive","build","store","reconcile_readers")):
                return reply("blocked")
            if plan["exclusive"]() is not True or not all(production_rollback_ready(*manifest[k]) for k in steps):
                return reply("blocked")
            return reply("ready") if executor_stop_active() is False else reply("blocked")
        except Exception:
            return reply("blocked")
