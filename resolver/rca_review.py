"""Append-only operator RCA verdicts and minimal curated export."""
import hashlib
import json
import re
import sqlite3
import time
from contextlib import closing

RCA_REVIEW_KINDS=frozenset(("cpu_pressure","dns_path_failure","primary_wan_failure","storage_health_failure","integration_dependency_failure","origin_failure","public_dns_failure","tls_failure","physical_link_failure","administrative_link_state","upstream_dependency_failure","configuration_change_candidate","capacity_pressure","memory_pressure","process_crash","authentication_failure","dns_failure","storage_io"))
RCA_VERDICTS=frozenset(("confirmed","refuted","inconclusive"))
def rca_review_schema(db):
    db.execute("CREATE TABLE IF NOT EXISTS rca_reviews(seq INTEGER PRIMARY KEY,incident TEXT,generation INTEGER,digest TEXT,hypothesis TEXT,verdict TEXT,created REAL)")
def rca_review(database,body,now=None):
    if not isinstance(body,dict) or set(body)!={"incident","generation","digest","hypothesis","verdict"}:
        raise ValueError("Invalid RCA review")
    i,g,d,h,v=(body[k] for k in ("incident","generation","digest","hypothesis","verdict"))
    if not isinstance(i,str) or not 1<=len(i)<=256 or type(g) is not int or g<1 or not isinstance(d,str) or not re.fullmatch(r"[a-f0-9]{64}",d) or not isinstance(h,str) or h not in RCA_REVIEW_KINDS or not isinstance(v,str) or v not in RCA_VERDICTS:
        raise ValueError("Invalid RCA review identity")
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        rca_review_schema(db)
        row=db.execute("SELECT result FROM rca_assessments WHERE incident=? AND generation=? AND digest=?",(i,g,d)).fetchone()
        if not row or not any(x.get("hypothesis")==h for x in json.loads(row[0]).get("hypotheses",[])):
            raise ValueError("Hypothesis not found")
        old=db.execute("SELECT verdict FROM rca_reviews WHERE incident=? AND generation=? AND digest=? AND hypothesis=? ORDER BY seq DESC LIMIT 1",(i,g,d,h)).fetchone()
        if old and old[0]==v:
            return {"status":"unchanged"}
        db.execute("INSERT INTO rca_reviews(incident,generation,digest,hypothesis,verdict,created) VALUES (?,?,?,?,?,?)",(i,g,d,h,v,time.time() if now is None else now))
    return {"status":"recorded"}
def rca_reviewable(database):
    with closing(sqlite3.connect(database)) as db,db:
        rca_review_schema(db)
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='rca_assessments' AND type='table'").fetchone():
            return []
        rows=db.execute("SELECT incident,generation,digest,observed,result FROM rca_assessments ORDER BY observed DESC LIMIT 50").fetchall()
        output=[]
        for i,g,d,t,raw in rows:
            for h in json.loads(raw).get("hypotheses",[])[:10]:
                kind=h.get("hypothesis")
                if kind not in RCA_REVIEW_KINDS:
                    continue
                verdict=db.execute("SELECT verdict FROM rca_reviews WHERE incident=? AND generation=? AND digest=? AND hypothesis=? ORDER BY seq DESC LIMIT 1",(i,g,d,kind)).fetchone()
                output.append({"incident":i,"generation":g,"digest":d,"observed":t,"hypothesis":kind,"confidence":h.get("confidence"),"verdict":verdict[0] if verdict else None,"authority":"none"})
        return output[:100]
def rca_training_rows(database):
    with closing(sqlite3.connect(database)) as db,db:
        rca_review_schema(db)
        tables={x[0] for x in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"rca_assessments","resolver_episodes"}<=tables:
            return []
        rows=db.execute("""SELECT r.hypothesis,r.verdict,e.fingerprint,e.outcome
        FROM rca_reviews r JOIN resolver_episodes e ON e.incident=r.incident AND e.generation=r.generation
        WHERE r.seq=(SELECT MAX(x.seq) FROM rca_reviews x WHERE x.incident=r.incident AND x.generation=r.generation AND x.digest=r.digest AND x.hypothesis=r.hypothesis)
        ORDER BY r.seq LIMIT 10000""").fetchall()
    return [{"schema_version":3,"record_type":"rca_operator_review","fingerprint_hash":hashlib.sha256(fp.encode()).hexdigest(),"hypothesis":h,"operator_verdict":v,"outcome":o if o in ("resolved","escalated","superseded") else None,"requires_human_curation":True} for h,v,fp,o in rows if h in RCA_REVIEW_KINDS and v in RCA_VERDICTS and isinstance(fp,str)]
def jira_rca_publish(database,client,now=None):
    """Send only reviewed taxonomy labels, not raw logs or incident identifiers."""
    now=time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        rca_review_schema(db)
        db.execute("CREATE TABLE IF NOT EXISTS jira_rca_delivery(review_seq INTEGER PRIMARY KEY,problem_id TEXT,state TEXT,updated REAL)")
        tables={x[0] for x in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"jira_problems","maintenance_items","resolver_episodes"}<=tables:
            return "idle"
        row=db.execute("""SELECT r.seq,r.hypothesis,r.verdict,p.id,p.issue_key
        FROM rca_reviews r JOIN resolver_episodes e ON e.incident=r.incident AND e.generation=r.generation
        JOIN maintenance_items m ON m.source='recurrence' AND m.target=e.fingerprint
        JOIN jira_problems p ON p.id=m.id AND p.state='sent'
        LEFT JOIN jira_rca_delivery d ON d.review_seq=r.seq
        WHERE d.review_seq IS NULL AND r.seq=(SELECT MAX(x.seq) FROM rca_reviews x WHERE x.incident=r.incident AND x.generation=r.generation AND x.digest=r.digest AND x.hypothesis=r.hypothesis)
        ORDER BY r.seq LIMIT 1""").fetchone()
        if not row:
            return "idle"
        seq,h,v,problem,key=row
        if h not in RCA_REVIEW_KINDS or v not in RCA_VERDICTS:
            raise ValueError("Invalid RCA metadata")
        key=client._validate_key(key)
        db.execute("INSERT INTO jira_rca_delivery VALUES (?,?,'claimed',?)",(seq,problem,now))
    state="uncertain"
    try:
        client._write("/rest/api/3/issue/"+key+"/comment",{"body":client.document("InfraOps operator RCA review: "+h+" = "+v+". Does not authorize repair or close problem.")})
        state="sent"
    finally:
        with closing(sqlite3.connect(database)) as db,db:
            db.execute("UPDATE jira_rca_delivery SET state=?,updated=? WHERE review_seq=?",(state,time.time(),seq))
    return state
