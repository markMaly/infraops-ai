"""Read-only reconciliation of interrupted transactions.

The trusted executor supplies a quiescence check and enrolled adapter identity.
An observation cannot establish that a previous command executed successfully.
No automatic replay or rollback is performed.
"""
import sqlite3
import time
from contextlib import closing
from .rollback_engine import canonical_state

RECOVERABLE_STATES=frozenset(("claimed","applying","verifying","rolling_back","uncertain","rollback_uncertain","rollback_unverified","verification_unknown","verification_failed"))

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
        db.execute("INSERT INTO repair_reconciliation(dispatch_id,phase,observation,observed) VALUES (?,?,?,?)",(dispatch_id,phase,result,time.time()))
    return {"status":result,"automatic_replay":False,"requires_operator_review":True}

def reconciliation_history(database,dispatch_id):
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='repair_reconciliation'").fetchone():
            return []
        return [{"phase":p,"observation":o,"observed":t} for p,o,t in db.execute("SELECT phase,observation,observed FROM repair_reconciliation WHERE dispatch_id=? ORDER BY seq DESC LIMIT 50",(dispatch_id,))]
