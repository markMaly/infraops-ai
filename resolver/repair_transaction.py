"""Executor-side transaction contract for future explicitly enrolled adapters.
No production adapter is registered by this module. Adapter callbacks are trusted code,
not model-provided commands. Ambiguous writes are never automatically rolled back/replayed.
"""
import sqlite3
import time
from contextlib import closing
from .auto_policy import authorize_auto_write,authorize_live_auto_write
from .executor_guard import trusted_agent_database

def execute_repair_transaction(database,dispatch_id,mode,operation,checks,apply,verify,rollback=None,verify_rollback=None,stop=None,*,snapshot_store=None,snapshot=None,application_verification_required=False,admission=None):
    if not isinstance(dispatch_id,str) or not dispatch_id or len(dispatch_id)>128:
        raise ValueError("Invalid dispatch ID")
    def stopped():
        try:
            return stop is None or stop() is not False
        except Exception:
            return True
    if stopped():
        return "blocked"
    # Caller supplies independent evidence; rollback availability is checked here too.
    if not isinstance(checks,dict) or not isinstance(operation,dict):
        return "blocked"
    checks=dict(checks)
    operation=dict(operation)
    checks["rollback_ready"]=checks.get("rollback_ready") is True and callable(rollback) and callable(verify_rollback)
    if not callable(apply) or not callable(verify):
        return "blocked"
    if snapshot_store is not None or snapshot is not None:
        if snapshot_store is None or snapshot is None:
            return "blocked"
        try:
            # Persist and authenticate the baseline before any write is claimed.
            snapshot_store.save(dispatch_id,snapshot)
            if snapshot_store.load(dispatch_id,snapshot.target,snapshot.adapter_version)!=snapshot:
                return "blocked"
        except Exception:
            return "blocked"
    if not authorize_auto_write(mode,operation,checks)[0]:
        return "blocked"
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("CREATE TABLE IF NOT EXISTS repair_transactions (dispatch_id TEXT PRIMARY KEY,state TEXT NOT NULL,updated REAL NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS repair_transaction_journal (seq INTEGER PRIMARY KEY,dispatch_id TEXT,state TEXT,observed REAL)")
        db.execute("BEGIN IMMEDIATE")
        # A missing summary row must not resurrect a previously consumed dispatch.
        if db.execute("SELECT 1 FROM repair_transaction_journal WHERE dispatch_id=? LIMIT 1",(dispatch_id,)).fetchone():
            return "duplicate"
        stamp=time.time()
        claim=db.execute("INSERT OR IGNORE INTO repair_transactions VALUES (?,'claimed',?)",(dispatch_id,stamp))
        if claim.rowcount!=1:
            return "duplicate"
        db.execute("INSERT INTO repair_transaction_journal(dispatch_id,state,observed) VALUES (?,'claimed',?)",(dispatch_id,stamp))
    previous="claimed"
    def persist(state):
        nonlocal previous
        with closing(sqlite3.connect(database)) as db,db:
            db.execute("CREATE TABLE IF NOT EXISTS repair_transaction_journal (seq INTEGER PRIMARY KEY,dispatch_id TEXT,state TEXT,observed REAL)")
            stamp=time.time()
            changed=db.execute("UPDATE repair_transactions SET state=?,updated=? WHERE dispatch_id=? AND state=?",(state,stamp,dispatch_id,previous)).rowcount
            if changed!=1:
                raise RuntimeError("Repair transaction state changed")
            db.execute("INSERT INTO repair_transaction_journal(dispatch_id,state,observed) VALUES (?,?,?)",(dispatch_id,state,stamp))
        previous=state
        return state
    if stopped():
        return persist("blocked")
    persist("applying")
    if stopped():
        return persist("blocked")
    if (application_verification_required or admission is not None) and not authorize_live_auto_write(mode,operation,checks,admission)[0]:
        return persist("blocked")
    if stopped():
        return persist("blocked")
    try:
        # Only explicit applied=True establishes completed execution.
        if apply() is not True:
            return persist("uncertain")
    except Exception:
        return persist("uncertain")
    persist("verifying")
    try:
        result=verify()
    except Exception:
        return persist("verification_unknown")
    if result is True:
        return persist("process_verified" if application_verification_required else "verified")
    if result is not False:
        return persist("verification_unknown")
    if operation.get("rollback_tested") is not True or not checks["rollback_ready"] or stopped():
        return persist("verification_failed")
    persist("rolling_back")
    if stopped():
        return persist("verification_failed")
    # Reauthenticate the durable rollback baseline after the journal write.
    if snapshot_store is not None:
        try:
            if snapshot_store.load(dispatch_id,snapshot.target,snapshot.adapter_version)!=snapshot:
                return persist("rollback_unverified")
        except Exception:
            return persist("rollback_unverified")
    if stopped():
        return persist("verification_failed")
    try:
        if rollback() is not True:
            return persist("rollback_uncertain")
        return persist("rolled_back" if verify_rollback() is True else "rollback_unverified")
    except Exception:
        return persist("rollback_uncertain")


def record_blocked_without_write(database,dispatch_id,now=None):
    """Persist blocked when policy denied before a device write, avoiding sticky claim quarantine."""
    if not isinstance(dispatch_id,str) or not dispatch_id or len(dispatch_id)>128:
        raise ValueError("Invalid dispatch ID")
    now=time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("CREATE TABLE IF NOT EXISTS repair_transactions (dispatch_id TEXT PRIMARY KEY,state TEXT NOT NULL,updated REAL NOT NULL)")
        db.execute("CREATE TABLE IF NOT EXISTS repair_transaction_journal (seq INTEGER PRIMARY KEY,dispatch_id TEXT,state TEXT,observed REAL)")
        db.execute("BEGIN IMMEDIATE")
        if db.execute("SELECT 1 FROM repair_transactions WHERE dispatch_id=? UNION ALL SELECT 1 FROM repair_transaction_journal WHERE dispatch_id=? LIMIT 1",(dispatch_id,dispatch_id)).fetchone():
            return False
        db.execute("INSERT INTO repair_transactions VALUES (?,'blocked',?)",(dispatch_id,now))
        db.execute("INSERT INTO repair_transaction_journal(dispatch_id,state,observed) VALUES (?,'blocked',?)",(dispatch_id,now))
    return True

def reconcile_application_verification(db,dispatch,target,agent_database=None,now=None):
    """Promote only an exact agent proof from the shared live database.
    Called under the executor ledger write transaction; never accepts proof via RPC.
    A failure or unavailable database leaves the process-verified claim quarantined.
    """
    import os
    import json
    import math
    import re
    from pathlib import Path
    if not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
        return False
    now=time.time() if now is None else now
    try:
        row=db.execute("SELECT state,updated FROM repair_transactions WHERE dispatch_id=?",(dispatch,)).fetchone()
        if not row or row[0]!="process_verified":
            return False
        path=Path(agent_database if agent_database is not None else os.environ.get("INFRAOPS_AGENT_STOP_DATABASE",""))
        if not trusted_agent_database(path):
            return False
        with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=1)) as agent:
            proofs=agent.execute("""SELECT m.evidence,m.created,e.ended,o.created
                FROM resolver_outcomes o JOIN resolver_episodes e
                  ON e.incident=o.incident AND e.generation=o.generation AND e.fingerprint=o.fingerprint
                JOIN resolver_memory m ON m.id=o.incident||':'||o.generation AND m.incident=o.incident AND m.fingerprint=o.fingerprint
                JOIN recovery_reservations h ON h.incident=o.incident AND h.generation=o.generation AND h.dispatch=o.operation
                WHERE o.operation=? AND o.outcome='verified_repair' AND o.attempts=1
                  AND h.target=? AND h.state='awaiting_executor_ack'
                  AND e.outcome='resolved' AND m.created BETWEEN e.started AND e.ended
                  AND NOT EXISTS (SELECT 1 FROM resolver_outcomes x WHERE x.incident=o.incident AND x.generation=o.generation
                    AND (x.outcome IN ('escalated','observed_recovery') OR (x.operation IS NOT NULL AND x.operation<>o.operation)))
                LIMIT 2""",(dispatch,target)).fetchall()
            if not proofs and agent.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='forward_terminal_proofs'").fetchone():
                forward=agent.execute("""SELECT p.observed,s.updated,b.incident,b.generation
                    FROM forward_terminal_proofs p JOIN recovery_sequences q ON q.id=p.sequence_id AND q.contract=p.contract
                    JOIN forward_sequence_bindings b ON b.sequence_id=q.id AND b.targets=p.targets
                    JOIN recovery_sequence_steps s ON s.sequence_id=q.id
                    JOIN forward_step_tokens f ON f.sequence_id=q.id AND f.step=s.step AND f.dispatch=s.dispatch
                    JOIN resolver_cases c ON c.id=b.incident AND c.generation=b.generation
                    WHERE f.target=? AND f.dispatch=? AND s.state='verified'
                    AND q.state='terminal_review' AND c.phase='dispatching' AND c.attempts=1
                    AND EXISTS (SELECT 1 FROM json_each(b.targets) WHERE value=f.target)
                    LIMIT 2""",(target,dispatch)).fetchall()
                if len(forward)==1:
                    observed,step_updated,incident,generation=forward[0]
                    if not all(type(v) in (int,float) and math.isfinite(v) for v in (observed,step_updated,row[1],now)) or not row[1]<=step_updated<=observed<=now or now-observed>120:
                        return False
                    kind,alias=target.split(":",1)
                    if kind=="service" or (kind=="docker" and alias in ("prometheus","loki","alloy","grafana")):
                        proofs=[(json.dumps({"operation":dispatch,"independent_health":True,"device":alias,"kind":"technitium" if kind=="service" else "docker"}),observed,observed,observed)]
        if len(proofs)!=1:
            return False
        raw,created,ended,outcome_created=proofs[0]
        if not all(type(v) in (int,float) and math.isfinite(v) for v in (row[1],created,ended,outcome_created,now)) or not row[1]<=created<=outcome_created<=ended<=now:
            return False
        proof=json.loads(raw)
        if not isinstance(proof,dict) or proof.get("operation")!=dispatch or proof.get("independent_health") is not True:
            return False
        kind,alias=target.split(":",1)
        allowed={"service":("ubuntu","technitium"),"docker":("docker","cloudflared"),"network":("network",),"maintenance":("plex","certificate","fibaro","wan")}
        if proof.get("device")!=alias or proof.get("kind") not in allowed.get(kind,()):
            return False
        # A caller may deliberately catch a reconciliation failure and commit
        # unrelated changes. Never leave a promoted ledger row without its audit.
        db.execute("SAVEPOINT application_verification")
        try:
            db.execute("CREATE TABLE IF NOT EXISTS repair_transaction_journal (seq INTEGER PRIMARY KEY,dispatch_id TEXT,state TEXT,observed REAL)")
            changed=db.execute("UPDATE repair_transactions SET state='application_verified',updated=? WHERE dispatch_id=? AND state='process_verified' AND updated=?",(now,dispatch,row[1])).rowcount
            if changed!=1:
                db.execute("ROLLBACK TO application_verification")
                db.execute("RELEASE application_verification")
                return False
            db.execute("INSERT INTO repair_transaction_journal(dispatch_id,state,observed) VALUES (?,'application_verified',?)",(dispatch,now))
        except BaseException:
            db.execute("ROLLBACK TO application_verification")
            db.execute("RELEASE application_verification")
            raise
        db.execute("RELEASE application_verification")
        return True
    except (OSError,ValueError,TypeError,AttributeError,sqlite3.Error):
        return False
