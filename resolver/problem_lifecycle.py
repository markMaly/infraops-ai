"""Durable Problem updates, with deliberately narrow automatic closure.

No free-form device data or Jira text authorizes a transition. A recurring
incident is never closed automatically merely because individual repairs worked.
"""
import hashlib
import json
import math
import re
import sqlite3
import time
from contextlib import closing
from .problem_management import problem_label

PROBLEM_LIFECYCLE_SOURCES=frozenset(("certificate","capacity","backup","nas","recurrence","prediction"))
PROBLEM_CLOSABLE=frozenset(("certificate","prediction"))

def problem_lifecycle_schema(db):
    db.execute("CREATE TABLE IF NOT EXISTS jira_problem_lifecycle(id TEXT,digest TEXT,action TEXT,state TEXT,updated REAL,PRIMARY KEY(id,digest,action))")

def problem_lifecycle_candidates(database,now):
    with closing(sqlite3.connect(database)) as db,db:
        problem_lifecycle_schema(db)
        tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"maintenance_items","jira_problems"}<=tables:
            return []
        rows=db.execute("""SELECT m.id,m.source,m.status,m.severity,m.state,m.occurrences,m.last_evidence,p.issue_key
          FROM maintenance_items m JOIN jira_problems p ON m.id=p.id
          WHERE p.state='sent' AND p.issue_key IS NOT NULL AND m.last_evidence BETWEEN ? AND ?
          ORDER BY m.last_seen DESC LIMIT 200""",(now-604800,now+5)).fetchall()
        output=[]
        for ident,source,status,severity,state,count,stamp,key in rows:
            if source not in PROBLEM_LIFECYCLE_SOURCES or not isinstance(ident,str) or not re.fullmatch(r"[a-f0-9]{64}",ident) or state not in ("open","cleared_observed") or type(count) is not int or count<1 or type(stamp) not in (int,float) or not math.isfinite(stamp) or not -5<=now-stamp<=(604800 if source=="recurrence" else 1800):
                continue
            # These are finite enumerations emitted by the maintenance engine.
            if status not in {"expired","hostname_mismatch","chain_untrusted","not_yet_valid","expiring","healthy","threshold_exceeded","projected_threshold","insufficient_copies","stale_backup","freshness_unknown","metadata_ready_restore_unverified","health_warning","capacity_warning","observed_normal","sustained_pressure","rising_pressure","repeated_incident"} or severity not in ("critical","high","medium"):
                continue
            digest=hashlib.sha256(json.dumps([source,status,severity,state,count],separators=(",",":")).encode()).hexdigest()
            output.append({"id":ident,"source":source,"status":status,"severity":severity,"state":state,"occurrences":count,"digest":digest,"key":key})
        return output

def problem_remote_identity(client,item,issue_type):
    key=client._validate_key(item["key"])
    issue=client._read("/rest/api/3/issue/"+key+"?fields=issuetype,labels,status")
    fields=issue.get("fields",{})
    if fields.get("issuetype",{}).get("id")!=issue_type or problem_label(item["id"]) not in fields.get("labels",[]):
        raise ValueError("Remote Problem identity mismatch")
    category=fields.get("status",{}).get("statusCategory",{}).get("key")
    if category not in ("new","indeterminate","done"):
        raise ValueError("Unknown Problem workflow state")
    return key,category

def problem_lifecycle_claim(database,item,action,now):
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        problem_lifecycle_schema(db)
        # Do not retry an uncertain write, even on a later state digest.
        if db.execute("SELECT 1 FROM jira_problem_lifecycle WHERE id=? AND action=? AND state IN ('claimed','uncertain')",(item["id"],action)).fetchone():
            return False
        return db.execute("INSERT OR IGNORE INTO jira_problem_lifecycle VALUES (?,?,?,'claimed',?)",(item["id"],item["digest"],action,now)).rowcount==1

def problem_lifecycle_finish(database,item,action,state):
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("UPDATE jira_problem_lifecycle SET state=?,updated=? WHERE id=? AND digest=? AND action=?",(state,time.time(),item["id"],item["digest"],action))

def problem_lifecycle_current(database,item,now):
    return any(x==item for x in problem_lifecycle_candidates(database,now))

def problem_lifecycle_sync(database,client,issue_type,close_transition=None,now=None):
    now=time.time() if now is None else now
    if not isinstance(issue_type,str) or not re.fullmatch(r"[0-9]{1,20}",issue_type):
        raise ValueError("Invalid Problem type")
    if close_transition is not None and (not isinstance(close_transition,str) or not re.fullmatch(r"[0-9]{1,20}",close_transition)):
        raise ValueError("Invalid Problem close transition")
    for item in problem_lifecycle_candidates(database,now):
        with closing(sqlite3.connect(database)) as db:
            prior=db.execute("SELECT action,state FROM jira_problem_lifecycle WHERE id=? AND digest=?",(item["id"],item["digest"])).fetchall()
        actions=dict(prior)
        if "comment" not in actions:
            key,category=problem_remote_identity(client,item,issue_type)
            if not problem_lifecycle_current(database,item,now) or not problem_lifecycle_claim(database,item,"comment",now):
                continue
            state="uncertain"
            try:
                message="InfraOps maintenance observation: "+item["source"]+"; "+item["status"]+"; "+item["state"]+"; severity "+item["severity"]+"; occurrences "+str(item["occurrences"])+"."
                if item["state"]=="open" and category=="done":
                    message+=" Risk remains or has returned; review reopening. No automatic reopen."
                if item["source"]=="recurrence":
                    message+=" Incident recovery does not establish permanent root cause removal."
                client._write("/rest/api/3/issue/"+key+"/comment",{"body":client.document(message)})
                state="sent"
            finally:
                problem_lifecycle_finish(database,item,"comment",state)
            return state
        if actions.get("comment")!="sent" or "close" in actions or close_transition is None or item["source"] not in PROBLEM_CLOSABLE or item["state"]!="cleared_observed" or item["status"] not in ("healthy","observed_normal"):
            continue
        key,category=problem_remote_identity(client,item,issue_type)
        if not problem_lifecycle_current(database,item,now) or not problem_lifecycle_claim(database,item,"close",now):
            continue
        state="uncertain"
        try:
            result=client.close_verified_incident(key,close_transition)
            state="sent" if result in ("closed","already_done") else "blocked" if result=="transition_unavailable" else "uncertain"
        finally:
            problem_lifecycle_finish(database,item,"close",state)
        return state
    return "idle"

def problem_lifecycle_snapshot(database):
    with closing(sqlite3.connect(database)) as db,db:
        problem_lifecycle_schema(db)
        rows=db.execute("SELECT id,action,state,updated FROM jira_problem_lifecycle ORDER BY updated DESC LIMIT 200").fetchall()
    return [{"problem_id":i,"action":a,"state":s,"updated":t,"automatic_replay":False} for i,a,s,t in rows]
