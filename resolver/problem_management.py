"""Durable Jira problem publication, distinct from incident identity and closure."""
import hashlib
import json
import re
import sqlite3
import time
from contextlib import closing

def problem_label(problem_id):
    if not isinstance(problem_id,str) or not re.fullmatch(r"[a-f0-9]{64}",problem_id):
        raise ValueError("Invalid problem identity")
    return "infraops-problem-"+problem_id

def problem_schema(db):
    db.execute("CREATE TABLE IF NOT EXISTS jira_problems(id TEXT PRIMARY KEY,state TEXT,issue_key TEXT,updated REAL)")
    db.execute("CREATE TABLE IF NOT EXISTS jira_problem_links(problem_id TEXT,incident_key TEXT,state TEXT,updated REAL,PRIMARY KEY(problem_id,incident_key))")

def problem_search(client,ident,issue_type):
    label=problem_label(ident)
    if not isinstance(issue_type,str) or not re.fullmatch(r"[0-9]{1,20}",issue_type):
        raise ValueError("Invalid problem issue type")
    result=client._write("/rest/api/3/search/jql",{"jql":f'project = "{client.project}" AND labels = "{label}" AND issuetype = {issue_type}',"fields":["issuetype","labels"],"maxResults":2})
    rows=result.get("issues")
    if not isinstance(rows,list) or result.get("nextPageToken") or result.get("isLast") is False or len(rows)>1:
        raise ValueError("Ambiguous problem search")
    if not rows:
        return None
    row=rows[0]
    fields=row.get("fields",{})
    if fields.get("issuetype",{}).get("id")!=issue_type or label not in fields.get("labels",[]):
        raise ValueError("Problem identity mismatch")
    return client._validate_key(row.get("key"))

def problem_create(client,ident,issue_type,source):
    if source not in ("certificate","capacity","backup","nas","recurrence","prediction") or not re.fullmatch(r"[0-9]{1,20}",issue_type):
        raise ValueError("Invalid problem metadata")
    label=problem_label(ident)
    response=client._write("/rest/api/3/issue",{"fields":{"project":{"key":client.project},"issuetype":{"id":issue_type},"summary":"InfraOps problem: "+source+" "+ident[:12],"labels":[label],"description":client.document("Investigate underlying cause of an enrolled maintenance risk. Problem identity: "+ident+". Incident recovery does not prove root cause removal.")}})
    return client._validate_key(response.get("key"))

def problem_publish(database,client,issue_type,now=None):
    now=time.time() if now is None else now
    if not isinstance(issue_type,str) or not re.fullmatch(r"[0-9]{1,20}",issue_type):
        raise ValueError("Invalid problem issue type")
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        problem_schema(db)
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='maintenance_items' AND type='table'").fetchone():
            return "idle"
        row=db.execute("SELECT m.id,m.source FROM maintenance_items m LEFT JOIN jira_problems p ON p.id=m.id WHERE p.id IS NULL AND m.state='open' AND m.last_evidence<=? AND m.last_evidence>=?-CASE WHEN m.source='recurrence' THEN 604800 ELSE 1800 END ORDER BY CASE m.severity WHEN 'critical' THEN 0 WHEN 'high' THEN 1 ELSE 2 END,m.first_seen LIMIT 1",(now+5,now)).fetchone()
        if not row:
            return "idle"
        ident,source=row
        problem_label(ident)
        db.execute("INSERT INTO jira_problems VALUES (?,'claimed',NULL,?)",(ident,now))
    key=None
    state="uncertain"
    try:
        key=problem_search(client,ident,issue_type)
        if key is None:
            key=problem_create(client,ident,issue_type,source)
        state="sent"
    finally:
        with closing(sqlite3.connect(database)) as db,db:
            db.execute("UPDATE jira_problems SET state=?,issue_key=?,updated=? WHERE id=?",(state,key,time.time(),ident))
    return state

def problem_link(database,client,link_type,now=None):
    now=time.time() if now is None else now
    if not isinstance(link_type,str) or not re.fullmatch(r"[0-9]{1,20}",link_type):
        raise ValueError("Invalid issue link type")
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        problem_schema(db)
        tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"maintenance_items","resolver_episodes","jira_delivery"}<=tables:
            return "idle"
        row=db.execute("""SELECT DISTINCT p.id,p.issue_key,d.issue_key FROM jira_problems p
          JOIN maintenance_items m ON m.id=p.id AND m.source='recurrence'
          JOIN resolver_episodes e ON e.fingerprint=m.target
          JOIN jira_delivery d ON d.incident=e.incident AND d.generation=e.generation AND d.state='sent'
          LEFT JOIN jira_problem_links l ON l.problem_id=p.id AND l.incident_key=d.issue_key
          WHERE p.state='sent' AND p.issue_key IS NOT NULL AND d.issue_key IS NOT NULL AND l.problem_id IS NULL
          ORDER BY p.id,d.issue_key LIMIT 1""").fetchone()
        if not row:
            return "idle"
        ident,problem,incident=row
        problem=client._validate_key(problem)
        incident=client._validate_key(incident)
        if problem==incident:
            raise ValueError("Cannot link issue to itself")
        db.execute("INSERT INTO jira_problem_links VALUES (?,?,'claimed',?)",(ident,incident,now))
    state="uncertain"
    try:
        issue=client._read("/rest/api/3/issue/"+problem+"?fields=issuelinks")
        links=issue.get("fields",{}).get("issuelinks")
        if not isinstance(links,list):
            raise ValueError("Missing issue links")
        exists=any(isinstance(l,dict) and str(l.get("type",{}).get("id"))==link_type and any(l.get(k,{}).get("key")==incident for k in ("inwardIssue","outwardIssue")) for l in links)
        if not exists:
            client._write("/rest/api/3/issueLink",{"type":{"id":link_type},"inwardIssue":{"key":problem},"outwardIssue":{"key":incident}})
        state="sent"
    finally:
        with closing(sqlite3.connect(database)) as db,db:
            db.execute("UPDATE jira_problem_links SET state=?,updated=? WHERE problem_id=? AND incident_key=?",(state,time.time(),ident,incident))
    return state
