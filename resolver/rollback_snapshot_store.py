"""Private authenticated snapshot storage; no automatic recovery writes."""
import json
import sqlite3
import time
import re
from contextlib import closing
from cryptography.fernet import Fernet
from .rollback_engine import RollbackSnapshot,canonical_state

class RollbackSnapshotStore:
    def __init__(self,database,key):
        self.database=database
        self.cipher=Fernet(key)
        with closing(sqlite3.connect(database)) as db,db:
            db.execute("CREATE TABLE IF NOT EXISTS rollback_snapshots (dispatch_id TEXT PRIMARY KEY, ciphertext BLOB NOT NULL)")
    @staticmethod
    def _identity(dispatch_id,target,version):
        if not isinstance(dispatch_id,str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}",dispatch_id):
            raise ValueError("Invalid dispatch ID")
        if not all(isinstance(v,str) and 0<len(v)<=128 for v in (target,version)):
            raise ValueError("Invalid adapter identity")
        return [dispatch_id,target,version]
    def save(self,dispatch_id,snapshot):
        if not isinstance(snapshot,RollbackSnapshot):
            raise ValueError("Invalid snapshot")
        identity=self._identity(dispatch_id,snapshot.target,snapshot.adapter_version)
        before=canonical_state(json.loads(snapshot.before))
        after=canonical_state(json.loads(snapshot.expected_after))
        if before!=snapshot.before or after!=snapshot.expected_after or before==after or set(json.loads(before))!=set(json.loads(after)):
            raise ValueError("Invalid snapshot projection")
        token=self.cipher.encrypt(json.dumps({"schema":1,"identity":identity,"before":before,"after":after,"created":time.time()}).encode())
        with closing(sqlite3.connect(self.database)) as db,db:
            # Never replace an earlier rollback baseline.
            db.execute("INSERT INTO rollback_snapshots VALUES (?,?)",(dispatch_id,token))
    def load(self,dispatch_id,target,version):
        identity=self._identity(dispatch_id,target,version)
        with closing(sqlite3.connect(self.database)) as db:
            row=db.execute("SELECT ciphertext FROM rollback_snapshots WHERE dispatch_id=?",(dispatch_id,)).fetchone()
        if row is None:
            raise KeyError("Snapshot unavailable")
        payload=json.loads(self.cipher.decrypt(row[0]))
        if payload.get("schema")!=1 or payload.get("identity")!=identity:
            raise ValueError("Snapshot identity mismatch")
        before=canonical_state(json.loads(payload["before"]))
        after=canonical_state(json.loads(payload["after"]))
        if before!=payload["before"] or after!=payload["after"] or before==after or set(json.loads(before))!=set(json.loads(after)):
            raise ValueError("Invalid stored snapshot")
        return RollbackSnapshot(target,version,before,after)

def interrupted_repair_inventory(database):
    """Read-only crash reconciliation queue. Never replay a claimed write."""
    with closing(sqlite3.connect(database)) as db:
        tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "repair_transactions" not in tables:
            return []
        rows=db.execute("SELECT dispatch_id,state,updated FROM repair_transactions WHERE state IN ('claimed','applying','verifying','rolling_back','uncertain','rollback_uncertain','rollback_unverified','verification_unknown','verification_failed','process_verified') ORDER BY updated LIMIT 100").fetchall()
        return [{"dispatch_id":i,"state":s,"updated":t,"requires_reconciliation":True,"automatic_replay":False} for i,s,t in rows]


def production_snapshot_store(base):
    """Executor-owned authenticated baseline storage. No automatic restore authority."""
    import os
    import stat
    from pathlib import Path
    base=Path(base)
    if not base.is_absolute() or base.resolve()!=base:
        raise ValueError("Canonical executor state directory required")
    info=base.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o022:
        raise ValueError("Untrusted executor state directory")
    fd=os.open(base/"rollback.key",os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
            raise ValueError("Private rollback key required")
        key=stream.read(45)
    if len(key)!=44:
        raise ValueError("Invalid rollback key")
    path=base/"rollback-snapshots.sqlite"
    try:
        fd=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
        os.close(fd)
    except FileExistsError:
        pass
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
        raise ValueError("Private rollback database required")
    return RollbackSnapshotStore(path,key)
