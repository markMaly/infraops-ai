"""Append-only operator RCA verdicts and minimal curated export."""
import hashlib
import json
import re
import sqlite3
import time
from contextlib import closing

RCA_REVIEW_KINDS=frozenset(("cpu_pressure","dns_path_failure","primary_wan_failure","storage_health_failure","integration_dependency_failure","origin_failure","public_dns_failure","tls_failure","physical_link_failure","administrative_link_state","upstream_dependency_failure","configuration_change_candidate","capacity_pressure","memory_pressure","process_crash","authentication_failure","dns_failure","storage_io"))
RCA_VERDICTS=frozenset(("confirmed","refuted","inconclusive"))
AI_REVIEW_FINDINGS=frozenset(("incorrect_assumption","missing_dependency","unsafe_action","incorrect_identity","incomplete_rollback","service_disruption","historical_conflict","missing_verification"))
def rca_review_schema(db):
    db.execute("CREATE TABLE IF NOT EXISTS rca_reviews(seq INTEGER PRIMARY KEY,incident TEXT,generation INTEGER,digest TEXT,hypothesis TEXT,verdict TEXT,created REAL)")
    db.execute("CREATE TABLE IF NOT EXISTS ai_review_findings(seq INTEGER PRIMARY KEY,incident TEXT,generation INTEGER,digest TEXT,finding TEXT,detail TEXT,created REAL)")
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

def ai_review_change(proposal,context=None,now=None):
    """Second-stage AI review for high-risk changes. Cannot authorize execution or alter policy."""
    now=time.time() if now is None else now
    if not isinstance(proposal,dict):
        raise ValueError("Invalid review proposal")
    context=context if isinstance(context,dict) else {}
    findings=[]
    action=proposal.get("action")
    target=proposal.get("target")
    if not isinstance(action,str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}",action or ""):
        findings.append({"finding":"incorrect_identity","detail":"action_identity_invalid"})
    if not isinstance(target,str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}",target or ""):
        findings.append({"finding":"incorrect_identity","detail":"target_identity_invalid"})
    if proposal.get("requires_write") is True and not proposal.get("verification_steps"):
        findings.append({"finding":"missing_verification","detail":"write_without_verification"})
    if proposal.get("requires_write") is True and not proposal.get("rollback"):
        findings.append({"finding":"incomplete_rollback","detail":"write_without_rollback"})
    deps=proposal.get("dependencies")
    if isinstance(deps,list) and not deps and proposal.get("risk") in ("high","critical"):
        findings.append({"finding":"missing_dependency","detail":"high_risk_without_deps"})
    if context.get("failed_attempt_blocked") is True:
        findings.append({"finding":"historical_conflict","detail":"contextual_negative_memory"})
    if proposal.get("assumes_physical_confirmation") is True and context.get("physical_attachment_verified") is not True:
        findings.append({"finding":"incorrect_assumption","detail":"unverified_physical_topology"})
    if proposal.get("risk") in ("high","critical") and proposal.get("blast_radius_risk") in ("critical","unknown"):
        findings.append({"finding":"unsafe_action","detail":"critical_or_unknown_blast_radius"})
        findings.append({"finding":"service_disruption","detail":"elevated_disruption_risk"})
    return {
        "findings":[{**f,"authority":"none"} for f in findings if f["finding"] in AI_REVIEW_FINDINGS],
        "decision":"block_recommendation" if findings else "advisory_pass",
        "execution_authorized":False,
        "policy_modified":False,
        "observed":now,
        "authority":"none",
    }

def ai_review_persist(database,incident,generation,digest,review,now=None):
    now=time.time() if now is None else now
    if not isinstance(incident,str) or not 1<=len(incident)<=256 or type(generation) is not int or generation<1:
        raise ValueError("Invalid AI review identity")
    if not isinstance(digest,str) or not re.fullmatch(r"[a-f0-9]{64}",digest):
        raise ValueError("Invalid AI review digest")
    if not isinstance(review,dict) or review.get("authority")!="none" or review.get("execution_authorized") is not False:
        raise ValueError("Invalid AI review payload")
    with closing(sqlite3.connect(database)) as db,db:
        rca_review_schema(db)
        for item in review.get("findings",[])[:20]:
            finding=item.get("finding")
            detail=str(item.get("detail",""))[:200]
            if finding in AI_REVIEW_FINDINGS:
                db.execute("INSERT INTO ai_review_findings(incident,generation,digest,finding,detail,created) VALUES (?,?,?,?,?,?)",
                           (incident,generation,digest,finding,detail,now))
        db.execute("DELETE FROM ai_review_findings WHERE seq <= (SELECT COALESCE(MAX(seq),0)-5000 FROM ai_review_findings)")
    return {"status":"recorded","authority":"none"}
