"""Read-only reconciliation of interrupted transactions.

The trusted executor supplies a quiescence check and enrolled adapter identity.
An observation cannot establish that a previous command executed successfully.
No automatic replay or rollback is performed.
"""
import sqlite3
import time
from contextlib import closing
from .rollback_engine import canonical_state
from .repair_transaction import reconcile_application_verification

RECOVERABLE_STATES=frozenset(("claimed","applying","verifying","rolling_back","uncertain","rollback_uncertain","rollback_unverified","verification_unknown","verification_failed","process_verified","verified"))

def reconcile_transaction(database,store,dispatch_id,target,version,read_state,quiescent):
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='repair_transactions'").fetchone():
            return {"status":"not_pending","automatic_replay":False}
        row=db.execute("SELECT state,updated FROM repair_transactions WHERE dispatch_id=?",(dispatch_id,)).fetchone()
    if row is None or row[0] not in RECOVERABLE_STATES:
        return {"status":"not_pending","automatic_replay":False}
    phase,updated=row
    result="evidence_unavailable"
    try:
        if quiescent() is not True:
            return {"status":"executor_not_quiescent","automatic_replay":False}
        snapshot=store.load(dispatch_id,target,version)
        current=canonical_state(read_state())
        if quiescent() is not True:
            return {"status":"executor_not_quiescent","automatic_replay":False}
        result="original_state_observed" if current==snapshot.before else "desired_state_observed" if current==snapshot.expected_after else "conflicting_state_observed"
    except Exception:
        pass
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        try:
            if quiescent() is not True:
                return {"status":"executor_not_quiescent","automatic_replay":False}
        except Exception:
            return {"status":"executor_not_quiescent","automatic_replay":False}
        current=db.execute("SELECT state,updated FROM repair_transactions WHERE dispatch_id=?",(dispatch_id,)).fetchone()
        if current!=(phase,updated):
            return {"status":"transaction_changed","automatic_replay":False}
        db.execute("CREATE TABLE IF NOT EXISTS repair_reconciliation (seq INTEGER PRIMARY KEY,dispatch_id TEXT,phase TEXT,observation TEXT,observed REAL)")
        # Repeated inventory passes must not grow the audit indefinitely when
        # neither the transaction version nor observed state has changed.
        db.execute("CREATE TABLE IF NOT EXISTS repair_reconciliation_cursor (dispatch_id TEXT PRIMARY KEY,phase TEXT NOT NULL,updated REAL NOT NULL,observation TEXT NOT NULL)")
        previous=db.execute("SELECT phase,updated,observation FROM repair_reconciliation_cursor WHERE dispatch_id=?",(dispatch_id,)).fetchone()
        if previous!=(phase,updated,result):
            db.execute("INSERT INTO repair_reconciliation(dispatch_id,phase,observation,observed) VALUES (?,?,?,?)",(dispatch_id,phase,result,time.time()))
            db.execute("INSERT INTO repair_reconciliation_cursor VALUES (?,?,?,?) ON CONFLICT(dispatch_id) DO UPDATE SET phase=excluded.phase,updated=excluded.updated,observation=excluded.observation",(dispatch_id,phase,updated,result))
    return {"status":result,"automatic_replay":False,"requires_operator_review":True}

def reconciliation_history(database,dispatch_id):
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='repair_reconciliation'").fetchone():
            return []
        return [{"phase":p,"observation":o,"observed":t} for p,o,t in db.execute("SELECT phase,observation,observed FROM repair_reconciliation WHERE dispatch_id=? ORDER BY seq DESC LIMIT 50",(dispatch_id,))]


def production_reconciliation_inventory(base,agent_database=None):
    """Fixed executor ledgers; no caller-selected paths or device mutations."""
    import os
    import stat
    from pathlib import Path
    result=[]
    for kind in ("service","docker","access","maintenance"):
        path=Path(base)/("automatic-"+kind+".sqlite")
        try:
            info=path.lstat()
        except FileNotFoundError:
            continue
        except OSError:
            result.append({"ledger":kind,"status":"unavailable","automatic_replay":False})
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077 or info.st_nlink!=1:
            result.append({"ledger":kind,"status":"untrusted","automatic_replay":False})
            continue
        try:
            with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)) as db:
                tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                claims={"service":"auto_service_claims","docker":"docker_claims","access":"access_claims","maintenance":"maintenance_claims"}[kind]
                if claims not in tables:
                    continue
                if "repair_transactions" in tables:
                    rows=db.execute("SELECT c.dispatch,COALESCE(t.state,'claim_without_transaction'),COALESCE(t.updated,c.created) FROM "+claims+" c LEFT JOIN repair_transactions t ON t.dispatch_id=c.dispatch WHERE t.state IS NULL OR t.state NOT IN ('application_verified','blocked','operator_released') ORDER BY c.created LIMIT 101").fetchall()
                else:
                    rows=db.execute("SELECT dispatch,'claim_without_transaction',created FROM "+claims+" ORDER BY created LIMIT 101").fetchall()
            result.extend({"ledger":kind,"dispatch_id":i,"state":state,"updated":stamp,"requires_operator_review":state!="operator_closed","automatic_replay":False} for i,state,stamp in rows[:100])
            if len(rows)>100:
                result.append({"ledger":kind,"status":"truncated","automatic_replay":False})
        except (sqlite3.Error,OSError,ValueError):
            result.append({"ledger":kind,"status":"unavailable","automatic_replay":False})
    if agent_database is not None:
        result.extend(production_forward_reconciliation_inventory(agent_database))
    return result


def production_forward_reconciliation_inventory(agent_database):
    """Read-only forward sequences awaiting offline operator disposition."""
    import os
    import stat
    import re
    from pathlib import Path
    path=Path(agent_database)
    try:
        info=path.lstat()
    except OSError:
        return [{"ledger":"forward","status":"unavailable","automatic_replay":False}]
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077 or info.st_nlink!=1:
        return [{"ledger":"forward","status":"untrusted","automatic_replay":False}]
    try:
        with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro",uri=True)) as db:
            tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if not {"recovery_sequences","forward_sequence_bindings","forward_step_tokens"}<=tables:
                return []
            rows=db.execute("""SELECT s.id,s.state,s.updated,b.incident,b.generation,
                COALESCE(r.disposition,'pending_review')
                FROM recovery_sequences s
                JOIN forward_sequence_bindings b ON b.sequence_id=s.id
                LEFT JOIN forward_reconciliation r ON r.sequence_id=s.id
                WHERE s.state NOT IN ('completed','blocked')
                ORDER BY s.updated LIMIT 101""").fetchall() if "forward_reconciliation" in tables else db.execute("""SELECT s.id,s.state,s.updated,b.incident,b.generation,'pending_review'
                FROM recovery_sequences s
                JOIN forward_sequence_bindings b ON b.sequence_id=s.id
                WHERE s.state NOT IN ('completed','blocked')
                ORDER BY s.updated LIMIT 101""").fetchall()
            result=[]
            for sequence,state,updated,incident,generation,disposition in rows[:100]:
                if not isinstance(sequence,str) or not re.fullmatch(r"[a-f0-9]{64}",sequence):
                    continue
                tokens=db.execute("""SELECT f.dispatch,f.target FROM forward_step_tokens f
                    WHERE f.sequence_id=? ORDER BY f.step""",(sequence,)).fetchall()
                claims=[]
                for d,t in tokens:
                    kind=t.split(":",1)[0] if isinstance(t,str) and ":" in t else None
                    if kind in ("service","docker") and isinstance(d,str):
                        claims.append({"dispatch":d,"target":t,"kind":kind,"dispatch_id":d})
                result.append({"ledger":"forward","sequence_id":sequence,"state":state,"updated":updated,
                    "incident":incident,"generation":generation,"disposition":disposition,
                    "claims":claims,
                    "requires_operator_review":True,"automatic_replay":False,"physical_claims":bool(tokens)})
            if len(rows)>100:
                result.append({"ledger":"forward","status":"truncated","automatic_replay":False})
            return result
    except (sqlite3.Error,OSError,ValueError):
        return [{"ledger":"forward","status":"unavailable","automatic_replay":False}]

def production_reconciliation_dispatch(q):
    if q!={"_ui":"repair_reconciliation_inventory"}:
        raise ValueError("Invalid reconciliation request")
    import os
    with LOCK:
        agent=os.environ.get("INFRAOPS_AGENT_STOP_DATABASE")
        return {"transactions":production_reconciliation_inventory(BASE,agent),"authority":"none","automatic_replay":False}


def operator_close_transaction(base,kind,dispatch,expected_state,expected_updated,operator,evidence,quiescent,stopped):
    """Offline operator disposition, not repair success or permission to replay."""
    import os
    import stat
    import re
    import math
    from pathlib import Path
    claims={"service":"auto_service_claims","docker":"docker_claims","access":"access_claims","maintenance":"maintenance_claims"}
    if kind not in claims or not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch) or expected_state not in RECOVERABLE_STATES|{"claim_without_transaction"} or type(expected_updated) not in (int,float) or not math.isfinite(expected_updated):
        raise ValueError("Invalid reconciliation identity")
    if not isinstance(operator,str) or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,128}",operator) or not isinstance(evidence,str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",evidence):
        raise ValueError("Operator and external evidence reference required")
    if stopped() is not True or quiescent() is not True:
        return "blocked"
    path=Path(base)/("automatic-"+kind+".sqlite")
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077 or info.st_nlink!=1:
        raise ValueError("Untrusted ledger")
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=rw",uri=True)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        claim=db.execute("SELECT created FROM "+claims[kind]+" WHERE dispatch=?",(dispatch,)).fetchone()
        if claim is None:
            return "not_pending"
        db.execute("CREATE TABLE IF NOT EXISTS repair_transactions (dispatch_id TEXT PRIMARY KEY,state TEXT NOT NULL,updated REAL NOT NULL)")
        row=db.execute("SELECT state,updated FROM repair_transactions WHERE dispatch_id=?",(dispatch,)).fetchone()
        current=row or ("claim_without_transaction",claim[0])
        if current!=(expected_state,expected_updated):
            return "transaction_changed"
        if stopped() is not True or quiescent() is not True:
            return "blocked"
        stamp=time.time()
        db.execute("CREATE TABLE IF NOT EXISTS operator_reconciliation (dispatch_id TEXT PRIMARY KEY,previous_state TEXT NOT NULL,previous_updated REAL NOT NULL,operator TEXT NOT NULL,evidence TEXT NOT NULL,closed REAL NOT NULL)")
        db.execute("INSERT INTO operator_reconciliation VALUES (?,?,?,?,?,?)",(dispatch,*current,operator,evidence,stamp))
        db.execute("INSERT INTO repair_transactions VALUES (?,'operator_closed',?) ON CONFLICT(dispatch_id) DO UPDATE SET state=excluded.state,updated=excluded.updated",(dispatch,stamp))
        db.execute("CREATE TABLE IF NOT EXISTS repair_transaction_journal (seq INTEGER PRIMARY KEY,dispatch_id TEXT,state TEXT,observed REAL)")
        db.execute("INSERT INTO repair_transaction_journal(dispatch_id,state,observed) VALUES (?,'operator_closed',?)",(dispatch,stamp))
    return "operator_closed"


def operator_release_quarantine(base,agent_database,kind,dispatch,expected_target,operator,evidence,quiescent,stopped):
    """Offline coordinated release. Keep all original claims and history.
    Agent reservation is removed first; executor quarantine stays until the
    final commit. A crash between databases remains blocked at the executor.
    """
    import os
    import stat
    import re
    from pathlib import Path
    mapping={"service":"service","docker":"docker","access":"network","maintenance":"maintenance"}
    if kind not in mapping or not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch) or not isinstance(expected_target,str) or not re.fullmatch(mapping[kind]+r":[A-Za-z0-9_.-]{1,128}",expected_target):
        raise ValueError("Invalid release identity")
    if not isinstance(operator,str) or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,128}",operator) or not isinstance(evidence,str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",evidence):
        raise ValueError("Invalid operator evidence")
    def safe():
        return stopped() is True and quiescent() is True
    if not safe():
        return "blocked"
    ledger=Path(base)/("automatic-"+kind+".sqlite")
    agent=Path(agent_database)
    for path in (ledger,agent):
        info=path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077 or info.st_nlink!=1:
            raise ValueError("Untrusted reconciliation database")
    with closing(sqlite3.connect(ledger.resolve().as_uri()+"?mode=rw",uri=True)) as ex,ex:
        ex.execute("BEGIN IMMEDIATE")
        row=ex.execute("SELECT state FROM repair_transactions WHERE dispatch_id=?",(dispatch,)).fetchone()
        if row!=("operator_closed",):
            return "not_closed"
        # Bind the agent target to the original executor claim, not just a caller assertion.
        import hashlib
        if kind=="service":
            claim=ex.execute("SELECT device FROM auto_service_claims WHERE dispatch=?",(dispatch,)).fetchone()
            bound="service:"+claim[0] if claim else None
        elif kind=="docker":
            claim=ex.execute("SELECT service FROM docker_claims WHERE dispatch=?",(dispatch,)).fetchone()
            bound="docker:"+claim[0] if claim else None
        elif kind=="access":
            claim=ex.execute("SELECT device,port FROM access_claims WHERE dispatch=?",(dispatch,)).fetchone()
            bound="network:"+hashlib.sha256((claim[0]+":"+claim[1]).encode()).hexdigest() if claim else None
        else:
            columns={r[1] for r in ex.execute("PRAGMA table_info(maintenance_claims)")}
            claim=ex.execute("SELECT kind,device,resource FROM maintenance_claims WHERE dispatch=?",(dispatch,)).fetchone() if "resource" in columns else None
            # Legacy rows without resource remain quarantined.
            bound="maintenance:"+hashlib.sha256(":".join(claim).encode()).hexdigest() if claim and all(isinstance(v,str) and v for v in claim) else None
        if bound!=expected_target:
            return "executor_target_unverified"
        closure=ex.execute("SELECT 1 FROM operator_reconciliation WHERE dispatch_id=? AND operator=? AND evidence=?",(dispatch,operator,evidence)).fetchone()
        if not closure:
            return "closure_mismatch"
        with closing(sqlite3.connect(agent.resolve().as_uri()+"?mode=rw",uri=True)) as ag,ag:
            ag.execute("BEGIN IMMEDIATE")
            reservation=ag.execute("SELECT target,incident,generation,state FROM recovery_reservations WHERE dispatch=?",(dispatch,)).fetchone()
            if reservation is None:
                prior=ag.execute("SELECT 1 FROM recovery_reservation_history WHERE dispatch=? AND target=? AND state='operator_released'",(dispatch,expected_target)).fetchone()
                if not prior:
                    return "reservation_missing"
            else:
                target,incident,generation,state=reservation
                if target!=expected_target or state!="quarantined":
                    return "reservation_mismatch"
                case=ag.execute("SELECT generation,phase FROM resolver_cases WHERE id=?",(incident,)).fetchone()
                if case is not None and (case[0]<generation or (case[0]==generation and case[1] not in ("escalated","resolved"))):
                    return "case_active"
                if not safe():
                    return "blocked"
                ag.execute("INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,?,?,?)",(target,incident,generation,dispatch,"operator_released",time.time()))
                ag.execute("DELETE FROM recovery_reservations WHERE dispatch=? AND state='quarantined'",(dispatch,))
        if not safe():
            return "executor_still_quarantined"
        stamp=time.time()
        ex.execute("CREATE TABLE IF NOT EXISTS operator_quarantine_release(dispatch_id TEXT PRIMARY KEY,target TEXT,operator TEXT,evidence TEXT,released REAL)")
        ex.execute("INSERT INTO operator_quarantine_release VALUES (?,?,?,?,?)",(dispatch,expected_target,operator,evidence,stamp))
        ex.execute("UPDATE repair_transactions SET state='operator_released',updated=? WHERE dispatch_id=?",(stamp,dispatch))
        ex.execute("INSERT INTO repair_transaction_journal(dispatch_id,state,observed) VALUES (?,'operator_released',?)",(dispatch,stamp))
    return "operator_released"


def operator_release_forward_quarantine(base,agent_database,sequence_id,expected_claims,operator,evidence,quiescent,stopped):
    """Offline forward quarantine release. Never replays starts or force-unlocks.

    Requires Emergency Stop, writer quiescence, exact sequence identity and an
    exact match of every physical forward_step_tokens row. Executor claims that
    exist for those dispatches must already be operator_closed with the same
    operator and evidence. Original tokens, claims and history are preserved.
    """
    import os
    import stat
    import re
    import json
    from pathlib import Path
    if not isinstance(sequence_id,str) or not re.fullmatch(r"[a-f0-9]{64}",sequence_id):
        raise ValueError("Invalid sequence identity")
    if not isinstance(operator,str) or not re.fullmatch(r"[A-Za-z0-9_.@-]{1,128}",operator) or not isinstance(evidence,str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",evidence):
        raise ValueError("Invalid operator evidence")
    if not isinstance(expected_claims,list) or len(expected_claims)>64:
        raise ValueError("Invalid forward claim inventory")
    normalized=[]
    seen=set()
    for claim in expected_claims:
        if not isinstance(claim,dict):
            raise ValueError("Invalid forward claim identity")
        # Inventory historically emitted dispatch_id; accept it as an alias for dispatch.
        if "dispatch" not in claim and isinstance(claim.get("dispatch_id"),str):
            claim={**claim,"dispatch":claim["dispatch_id"]}
        if set(claim) - {"dispatch_id"} != {"dispatch","target","kind"} and set(claim) != {"dispatch","target","kind"}:
            raise ValueError("Invalid forward claim identity")
        kind,dispatch,target=claim["kind"],claim["dispatch"],claim["target"]
        mapping={"service":"service","docker":"docker"}
        if kind not in mapping or not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
            raise ValueError("Invalid forward claim identity")
        if not isinstance(target,str) or not re.fullmatch(mapping[kind]+r":[A-Za-z0-9_.-]{1,128}",target) or not target.startswith(kind+":"):
            raise ValueError("Invalid forward claim identity")
        if dispatch in seen:
            raise ValueError("Duplicate forward claim")
        seen.add(dispatch)
        normalized.append((kind,dispatch,target))
    def safe():
        return stopped() is True and quiescent() is True
    if not safe():
        return "blocked"
    agent=Path(agent_database)
    info=agent.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077 or info.st_nlink!=1:
        raise ValueError("Untrusted reconciliation database")
    # Verify every existing executor claim is already closed before touching the
    # agent sequence gate. A missing claim is allowed only when the operator
    # named the exact agent-side token; it never authorizes replay.
    for kind,dispatch,target in normalized:
        ledger=Path(base)/("automatic-"+kind+".sqlite")
        try:
            info=ledger.lstat()
        except FileNotFoundError:
            continue
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077 or info.st_nlink!=1:
            raise ValueError("Untrusted ledger")
        with closing(sqlite3.connect(ledger.resolve().as_uri()+"?mode=ro",uri=True)) as ex:
            tables={r[0] for r in ex.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            claims={"service":"auto_service_claims","docker":"docker_claims"}[kind]
            if claims not in tables or not ex.execute("SELECT 1 FROM "+claims+" WHERE dispatch=?",(dispatch,)).fetchone():
                continue
            row=ex.execute("SELECT state FROM repair_transactions WHERE dispatch_id=?",(dispatch,)).fetchone() if "repair_transactions" in tables else None
            if row!=("operator_closed",):
                return "executor_not_closed"
            closure=ex.execute("SELECT 1 FROM operator_reconciliation WHERE dispatch_id=? AND operator=? AND evidence=?",(dispatch,operator,evidence)).fetchone() if "operator_reconciliation" in tables else None
            if not closure:
                return "closure_mismatch"
            if kind=="service":
                claim=ex.execute("SELECT device FROM auto_service_claims WHERE dispatch=?",(dispatch,)).fetchone()
                bound="service:"+claim[0] if claim else None
            else:
                claim=ex.execute("SELECT service FROM docker_claims WHERE dispatch=?",(dispatch,)).fetchone()
                bound="docker:"+claim[0] if claim else None
            if bound!=target:
                return "executor_target_unverified"
    if not safe():
        return "blocked"
    with closing(sqlite3.connect(agent.resolve().as_uri()+"?mode=rw",uri=True)) as ag,ag:
        ag.execute("BEGIN IMMEDIATE")
        tables={r[0] for r in ag.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"recovery_sequences","forward_sequence_bindings","forward_step_tokens","recovery_reservation_history"}<=tables:
            return "not_pending"
        row=ag.execute("SELECT state FROM recovery_sequences WHERE id=?",(sequence_id,)).fetchone()
        if row is None:
            return "not_pending"
        if row[0]=="blocked":
            prior=ag.execute("SELECT 1 FROM forward_reconciliation WHERE sequence_id=? AND disposition='operator_released'",(sequence_id,)).fetchone() if "forward_reconciliation" in tables else None
            return "operator_released" if prior else "not_pending"
        if row[0]!="uncertain":
            return "sequence_active"
        recon=ag.execute("SELECT disposition FROM forward_reconciliation WHERE sequence_id=?",(sequence_id,)).fetchone() if "forward_reconciliation" in tables else None
        if recon!=("operator_review",):
            return "not_reconciled"
        tokens=ag.execute("""SELECT f.dispatch,f.target,f.token FROM forward_step_tokens f
            WHERE f.sequence_id=? ORDER BY f.step""",(sequence_id,)).fetchall()
        actual={(d,t) for d,t,_ in tokens}
        expected={(d,t) for _,d,t in normalized}
        if actual!=expected or len(tokens)!=len(normalized):
            return "claim_mismatch"
        binding=ag.execute("SELECT incident,generation FROM forward_sequence_bindings WHERE sequence_id=?",(sequence_id,)).fetchone()
        if not binding:
            return "not_pending"
        incident,generation=binding
        case=ag.execute("SELECT generation,phase FROM resolver_cases WHERE id=?",(incident,)).fetchone() if "resolver_cases" in tables else None
        if case is not None and (case[0]<generation or (case[0]==generation and case[1] not in ("escalated","resolved","observing"))):
            return "case_active"
        if not safe():
            return "blocked"
        stamp=time.time()
        for _,dispatch,target in normalized:
            history=ag.execute("SELECT incident,generation FROM recovery_reservation_history WHERE dispatch=? AND target=? AND state='forward_claimed' ORDER BY seq DESC LIMIT 1",(dispatch,target)).fetchone()
            if history!=(incident,generation):
                return "claim_mismatch"
            ag.execute("INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,?,?,?)",(target,incident,generation,dispatch,"operator_released",stamp))
        if ag.execute("UPDATE recovery_sequences SET state='blocked',updated=? WHERE id=? AND state='uncertain'",(stamp,sequence_id)).rowcount!=1:
            ag.rollback()
            return "sequence_changed"
        ag.execute("""CREATE TABLE IF NOT EXISTS forward_reconciliation (
            sequence_id TEXT PRIMARY KEY,incident TEXT NOT NULL,generation INTEGER NOT NULL,
            previous_state TEXT NOT NULL,disposition TEXT NOT NULL,observed REAL NOT NULL)""")
        ag.execute("""CREATE TABLE IF NOT EXISTS forward_operator_release (
            sequence_id TEXT PRIMARY KEY,operator TEXT NOT NULL,evidence TEXT NOT NULL,
            claims TEXT NOT NULL,released REAL NOT NULL)""")
        ag.execute("UPDATE forward_reconciliation SET disposition='operator_released',observed=? WHERE sequence_id=? AND disposition='operator_review'",(stamp,sequence_id))
        ag.execute("INSERT INTO forward_operator_release VALUES (?,?,?,?,?)",(sequence_id,operator,evidence,json.dumps([{"dispatch":d,"target":t,"kind":k} for k,d,t in normalized],sort_keys=True),stamp))
        # Preserve tokens; clearing them would erase fencing history.
        remaining=ag.execute("SELECT COUNT(*) FROM forward_step_tokens WHERE sequence_id=?",(sequence_id,)).fetchone()[0]
        if remaining!=len(normalized):
            ag.rollback()
            return "claim_mismatch"
    return "operator_released"


def production_application_ack(q):
    """Fixed ledger-only RPC; no device writes, paths or caller-provided proof."""
    import os
    import stat
    import re
    import hashlib
    from pathlib import Path
    if set(q)!={"_ui","target","dispatch_id"} or q["_ui"]!="repair_application_ack":
        raise ValueError("Invalid acknowledgement request")
    target,dispatch=q["target"],q["dispatch_id"]
    if not isinstance(target,str) or not re.fullmatch(r"(service|docker|network|maintenance):[A-Za-z0-9_.-]{1,128}",target) or not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
        raise ValueError("Invalid acknowledgement identity")
    kind=target.split(":")[0]
    ledger={"service":"service","docker":"docker","network":"access","maintenance":"maintenance"}[kind]
    path=Path(BASE)/("automatic-"+ledger+".sqlite")
    try:
        with LOCK:
            info=path.lstat()
            if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077 or info.st_nlink!=1:
                return {"status":"unavailable"}
            with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=rw",uri=True,timeout=1)) as db,db:
                db.execute("BEGIN IMMEDIATE")
                query={"service":"SELECT device FROM auto_service_claims WHERE dispatch=?","docker":"SELECT service FROM docker_claims WHERE dispatch=?","network":"SELECT device,port FROM access_claims WHERE dispatch=?","maintenance":"SELECT kind,device,resource FROM maintenance_claims WHERE dispatch=?"}[kind]
                claim=db.execute(query,(dispatch,)).fetchone()
                if not claim or not all(isinstance(v,str) and v for v in claim):
                    return {"status":"unavailable"}
                bound=kind+":"+(claim[0] if kind in ("service","docker") else hashlib.sha256(":".join(claim).encode()).hexdigest())
                if bound!=target:
                    return {"status":"unavailable"}
                state=db.execute("SELECT state FROM repair_transactions WHERE dispatch_id=?",(dispatch,)).fetchone()
                if state!=("application_verified",) and not reconcile_application_verification(db,dispatch,target):
                    return {"status":"unavailable"}
                if not db.execute("SELECT 1 FROM repair_transaction_journal WHERE dispatch_id=? AND state='application_verified'",(dispatch,)).fetchone():
                    return {"status":"unavailable"}
            return {"status":"application_verified","target":target,"dispatch_id":dispatch}
    except (OSError,ValueError,TypeError,sqlite3.Error):
        return {"status":"unavailable"}
