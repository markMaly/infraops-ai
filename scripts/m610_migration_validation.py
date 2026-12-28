#!/usr/bin/env python3
"""Compare offline SQLite snapshots, never migrate or modify live databases.

Strict preservation of existing rows; intentional transformations require review.
"""
import argparse
from collections import Counter
from contextlib import closing
import hashlib
import json
import math
import os
from pathlib import Path
import sqlite3
import stat
import time

from resolver.infrastructure.persistence.private_file_security import windows_private_acl

TABLES=("incidents","incident_aliases","resolver_cases","resolver_journal",
        "resolver_memory","resolver_episodes","resolver_outcomes",
        "jira_delivery","jira_open_cases","resolver_jira_outbox",
        "recovery_reservations","jira_closure","jira_reopen",
        "resolver_forward_memory","resolver_forward_jira_delivery",
        "resolver_multi_audit","resolver_multi_jira_delivery",
        "recovery_reservation_history","recovery_multi_gate","repair_plans","repair_plan_events",
        "recovery_sequences","recovery_sequence_steps","forward_step_tokens",
        "forward_sequence_bindings","forward_peer_selection","forward_reconciliation",
        "forward_terminal_proofs","forward_finalizations",
        "resolver_multi_reconciliation","multi_repair_plans","multi_repair_events",
        "multi_repair_targets","multi_repair_reconciliation","cross_site_coordination_claims",
        "poe_execution_claims","port_execution_claims","physical_identity_evidence",
        "physical_verification_evidence","dns_recovery_reservation","dns_recovery_attempts",
        "dns_recovery_fences","dns_recovery_verification","authenticated_recovery_evidence",
        "integration_credentials","operator_config","resolver_settings","offline_recovery_manifest")
REQUIRED=("incidents","resolver_cases","resolver_journal","resolver_memory",
          "resolver_episodes","resolver_outcomes")
MAX_ROWS=250000
MAX_CELL_BYTES=4*1024*1024


def quote(name):
    return '"'+name.replace('"','""')+'"'


def identity(path):
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_nlink!=1:
        raise ValueError("Expected private operator-owned snapshot")
    if os.name == "nt":
        if getattr(info,"st_file_attributes",0)&getattr(stat,"FILE_ATTRIBUTE_REPARSE_POINT",0x400):
            raise ValueError("Expected private operator-owned snapshot")
        windows_private_acl(path)
        return (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns)
    if info.st_uid!=os.geteuid() or info.st_mode&0o077:
        raise ValueError("Expected private operator-owned snapshot")
    return (info.st_dev,info.st_ino,info.st_size,info.st_mtime_ns,info.st_ctime_ns)


def verify_snapshot(path):
    if not path.is_absolute() or path.resolve()!=path:
        raise ValueError("Canonical absolute snapshot required")
    if any(os.path.lexists(str(path)+suffix) for suffix in ("-wal","-shm","-journal")):
        raise ValueError("Standalone checkpointed snapshot required")
    return identity(path)


def open_snapshot(path):
    db=sqlite3.connect(path.as_uri()+"?mode=ro&immutable=1",uri=True,timeout=1)
    db.execute("PRAGMA query_only=ON")
    db.execute("PRAGMA trusted_schema=OFF")
    deadline=time.monotonic()+60
    db.set_progress_handler(lambda:int(time.monotonic()>deadline),1000)
    return db


def inventory(db):
    return {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def columns(db,table):
    return [r[1] for r in db.execute("PRAGMA table_info("+quote(table)+")")]


def row_digest(row):
    # Typed framing avoids ambiguity between NULL, empty text, BLOB and numeric values.
    encoded=[]
    for value in row:
        if isinstance(value,bytes):
            if len(value)>MAX_CELL_BYTES:
                raise ValueError("Cell too large")
            encoded.append(["blob",value.hex()])
        elif value is None:
            encoded.append(["null",None])
        elif type(value) in (str,int,float):
            if isinstance(value,str) and len(value.encode("utf-8"))>MAX_CELL_BYTES:
                raise ValueError("Cell too large")
            if isinstance(value,float) and not math.isfinite(value):
                raise ValueError("Nonfinite value")
            encoded.append([type(value).__name__,value])
        else:
            raise ValueError("Unsupported cell")
    return hashlib.sha256(json.dumps(encoded,ensure_ascii=True,separators=(",",":"),allow_nan=False).encode()).digest()


def counts(db,table,cols):
    sql="SELECT "+",".join(map(quote,cols))+" FROM "+quote(table)+" LIMIT ?"
    result=Counter()
    for i,row in enumerate(db.execute(sql,(MAX_ROWS+1,)),1):
        if i>MAX_ROWS:
            raise ValueError("Row limit exceeded")
        result[row_digest(row)]+=1
    return result


def compare(before,after,*,repeat=False):
    before,after=Path(before),Path(after)
    report={"scope":"offline_snapshot_comparison","repeat":repeat,"tables":{},
            "errors":[],"release_authorized":False,"rollback_authorized":False}
    try:
        original=verify_snapshot(before)
        migrated=verify_snapshot(after)
        if original[:2]==migrated[:2]:
            raise ValueError("Snapshots must be distinct")
        with closing(open_snapshot(before)) as a,closing(open_snapshot(after)) as b:
            for label,db in (("before",a),("after",b)):
                if db.execute("PRAGMA integrity_check").fetchall()!=[("ok",)]:
                    report["errors"].append(label+":integrity")
                if db.execute("PRAGMA foreign_key_check").fetchone() is not None:
                    report["errors"].append(label+":foreign_keys")
            ai,bi=inventory(a),inventory(b)
            for table in REQUIRED:
                if table not in ai:
                    report["errors"].append(table+":missing_required_before")
                if table not in bi:
                    report["errors"].append(table+":missing_required_after")
            # Preserve every existing user table, not just the known ledger list.
            # New integration and incident-memory schemas must not silently escape review.
            for table in sorted(ai - {"sqlite_sequence", "sqlite_stat1", "sqlite_stat4"}):
                if table not in bi:
                    report["errors"].append(table+":removed")
                    continue
                ac,bc=columns(a,table),columns(b,table)
                if not ac or not set(ac)<=set(bc) or (repeat and ac!=bc):
                    report["errors"].append(table+":schema_changed")
                    continue
                old,new=counts(a,table,ac),counts(b,table,ac)
                missing=sum((old-new).values())
                added=sum((new-old).values())
                report["tables"][table]={"before":sum(old.values()),"after":sum(new.values()),
                                         "missing_or_changed":missing,"added_or_changed":added}
                if missing or (repeat and added):
                    report["errors"].append(table+":data_changed")
            # AUTOINCREMENT high-water marks must never regress: deleted IDs
            # may still be referenced by durable external evidence.
            if "sqlite_sequence" in ai:
                if "sqlite_sequence" not in bi:
                    report["errors"].append("sqlite_sequence:removed")
                else:
                    def sequences(db):
                        result={}
                        for name,seq in db.execute("SELECT name,seq FROM sqlite_sequence"):
                            if not isinstance(name,str) or not name or name in result or type(seq) is not int or seq<0:
                                raise ValueError("Invalid SQLite sequence")
                            result[name]=seq
                        return result
                    old_seq,new_seq=sequences(a),sequences(b)
                    if any(name not in new_seq or new_seq[name]<seq for name,seq in old_seq.items()):
                        report["errors"].append("sqlite_sequence:regressed")
                    if repeat and old_seq!=new_seq:
                        report["errors"].append("sqlite_sequence:repeat_changed")
            if repeat and (ai!=bi or a.execute("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name").fetchall()!=b.execute("SELECT type,name,tbl_name,sql FROM sqlite_master ORDER BY type,name").fetchall()):
                report["errors"].append("repeat:schema_changed")
        if verify_snapshot(before)!=original or verify_snapshot(after)!=migrated:
            report["errors"].append("snapshot_changed_during_review")
    except (OSError,ValueError,TypeError,sqlite3.Error,OverflowError) as exc:
        report["errors"].append("review_failed:"+type(exc).__name__)
    report["status"]="REVIEW_REQUIRED" if report["errors"] else "PASS"
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--before",type=Path,required=True)
    parser.add_argument("--after",type=Path,required=True)
    parser.add_argument("--repeat",action="store_true")
    args=parser.parse_args()
    result=compare(args.before,args.after,repeat=args.repeat)
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="PASS" else 1


if __name__=="__main__":
    raise SystemExit(main())
