#!/usr/bin/env python3
"""Prepare a NEW recovery database; never replace the live database."""
import argparse
from contextlib import closing
import hashlib
import json
import os
from pathlib import Path
import sqlite3
import tempfile
import time
if __package__:
    from .sqlite_backup import stage_recovery, verify_backup
else:
    from sqlite_backup import stage_recovery, verify_backup


def prepare_recovery(source, destination, expected_sha256):
    destination=Path(destination)
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    with tempfile.TemporaryDirectory(prefix=".recovery-",dir=destination.parent) as directory:
        candidate=Path(directory)/"candidate.db"
        stage_recovery(source,candidate,expected_sha256)
        with closing(sqlite3.connect(candidate)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            required={"resolver_settings","resolver_cases","resolver_episodes","resolver_outcomes","resolver_journal","incidents","recovery_reservations"}
            if not required<=tables:
                raise ValueError("Unsupported agent recovery schema")
            row=db.execute("SELECT data FROM resolver_settings WHERE id=1").fetchone()
            if row is None:
                raise ValueError("Explicit resolver settings required for recovery")
            settings=json.loads(row[0])
            if not isinstance(settings,dict):
                raise ValueError("Invalid resolver settings")
            settings["emergency_stop"]=True
            settings["auto_mode"]="safe"
            db.execute("UPDATE resolver_settings SET data=? WHERE id=1",(json.dumps(settings),))
            stamp=time.time()
            rows=db.execute("SELECT id,generation,fingerprint,attempts,operation FROM resolver_cases WHERE phase NOT IN ('resolved','escalated','observing')").fetchall()
            for ident,generation,fingerprint,attempts,operation in rows:
                detail="Recovered historical case; independent executor reconciliation required"
                db.execute("UPDATE resolver_cases SET phase='escalated',detail=? WHERE id=? AND generation=?",(detail,ident,generation))
                db.execute("UPDATE incidents SET state='analysis_incomplete' WHERE id=?",(ident,))
                db.execute("UPDATE resolver_episodes SET ended=COALESCE(ended,?),outcome=COALESCE(outcome,'escalated') WHERE incident=? AND generation=?",(stamp,ident,generation))
                db.execute("INSERT OR IGNORE INTO resolver_outcomes VALUES (?,?,?,?,?,?,?,?)",(ident,generation,fingerprint,"escalated",attempts,operation,detail,stamp))
                db.execute("INSERT INTO resolver_journal(incident,ts,phase,data) VALUES (?,?,?,?)",(ident,stamp,"offline_recovery",json.dumps({"generation":generation,"detail":detail})))
            db.execute("UPDATE recovery_reservations SET state='quarantined'")
            if "repair_plans" in tables:
                db.execute("UPDATE repair_plans SET stage='halted' WHERE stage NOT IN ('completed','halted')")
            db.execute("CREATE TABLE IF NOT EXISTS offline_recovery_manifest (source_sha256 TEXT NOT NULL,prepared_at REAL NOT NULL,requires_operator_review INTEGER NOT NULL)")
            db.execute("INSERT INTO offline_recovery_manifest VALUES (?,?,1)",(expected_sha256,stamp))
            # A restored point-in-time database cannot establish which external
            # deliveries occurred after the backup. Retain all historical intents.
            if "resolver_jira_outbox" in tables:
                db.execute("CREATE TABLE IF NOT EXISTS jira_delivery (incident TEXT,generation INTEGER,state TEXT,issue_key TEXT,updated REAL,PRIMARY KEY(incident,generation))")
                db.execute("INSERT OR IGNORE INTO jira_delivery SELECT incident,generation,'uncertain',NULL,? FROM resolver_jira_outbox",(stamp,))
                db.execute("UPDATE jira_delivery SET state='uncertain',updated=? WHERE state<>'sent'",(stamp,))
        digest=hashlib.sha256()
        with candidate.open("rb+") as stream:
            for chunk in iter(lambda:stream.read(1048576),b""):
                digest.update(chunk)
            os.fsync(stream.fileno())
        checksum=digest.hexdigest()
        verify_backup(candidate,checksum)
        stage_recovery(candidate,destination,checksum)
        return {"sha256":checksum,"historical_cases_escalated":len(rows),"requires_operator_review":True,"automatic_replay":False}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source",type=Path)
    parser.add_argument("destination",type=Path)
    parser.add_argument("--sha256",required=True)
    args=parser.parse_args()
    print(json.dumps(prepare_recovery(args.source,args.destination,args.sha256)))


if __name__=="__main__":
    main()
