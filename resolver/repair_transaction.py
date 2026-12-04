"""Executor-side transaction contract for future explicitly enrolled adapters.
No production adapter is registered by this module. Adapter callbacks are trusted code,
not model-provided commands. Ambiguous writes are never automatically rolled back/replayed.
"""
import sqlite3
import time
from contextlib import closing
from .auto_policy import authorize_auto_write

def execute_repair_transaction(database,dispatch_id,mode,operation,checks,apply,verify,rollback=None,verify_rollback=None,stop=None,*,snapshot_store=None,snapshot=None,application_verification_required=False):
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
    checks=dict(checks)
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
        claim=db.execute("INSERT OR IGNORE INTO repair_transactions VALUES (?,'claimed',?)",(dispatch_id,time.time()))
        if claim.rowcount!=1:
            return "duplicate"
    def persist(state):
        with closing(sqlite3.connect(database)) as db,db:
            db.execute("CREATE TABLE IF NOT EXISTS repair_transaction_journal (seq INTEGER PRIMARY KEY,dispatch_id TEXT,state TEXT,observed REAL)")
            stamp=time.time()
            db.execute("UPDATE repair_transactions SET state=?,updated=? WHERE dispatch_id=?",(state,stamp,dispatch_id))
            db.execute("INSERT INTO repair_transaction_journal(dispatch_id,state,observed) VALUES (?,?,?)",(dispatch_id,state,stamp))
        return state
    if stopped():
        return persist("blocked")
    persist("applying")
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
    try:
        if rollback() is not True:
            return persist("rollback_uncertain")
        return persist("rolled_back" if verify_rollback() is True else "rollback_unverified")
    except Exception:
        return persist("rollback_uncertain")
