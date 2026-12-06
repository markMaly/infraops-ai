"""Local retrieval of related incident outcomes using a bounded symptom vocabulary.

Only curated concepts are indexed, never raw report text, credentials, addresses
or arbitrary labels. Similarity is diagnostic evidence, not execution authority.
"""
import re
import hashlib
import json
import sqlite3
import time
from contextlib import closing

SYMPTOM_CONCEPTS={
    "unavailable":("down","unreachable","offline","unavailable","stopped","not responding","nedostupny","vypadok"),
    "dns":("dns","resolver","nameserver","servfail","nxdomain","technitium"),
    "latency":("latency","slow","delay","timeout","rtt","pomaly"),
    "packet_loss":("packet loss","dropped packets","packetloss","loss"),
    "storage":("disk","filesystem","storage","volume","no space","disk full"),
    "memory":("memory","oom","out of memory","ram"),
    "cpu":("cpu","processor","load average"),
    "authentication":("authentication","unauthorized","forbidden","login","credential"),
    "monitoring":("alloy","prometheus","grafana","metrics","scrape","collector"),
    "network":("network","link","interface","ethernet","wan","routing","router","switch"),
    "certificate":("certificate","tls","ssl","expired cert"),
    "restart":("restart","crash","crashed","crashloop","reboot"),
    "cloudflare":("cloudflare","cloudflared","tunnel"),
    "power":("power","ups","battery","voltage"),
}

def symptom_concepts(labels):
    if not isinstance(labels,dict):
        return []
    # Only alert name/service/job; do not ingest arbitrary annotations or report bodies.
    text=" ".join(v[:512] for k in ("alertname","service","job") if isinstance((v:=labels.get(k)),str)).lower()
    text=re.sub(r"[_-]+"," ",text)
    return sorted(name for name,words in SYMPTOM_CONCEPTS.items() if any(re.search(r"(?<![a-z0-9])"+re.escape(word)+r"(?![a-z0-9])",text) for word in words))

def record_incident_concepts(db,incident,generation,labels):
    if not isinstance(incident,str) or not incident or len(incident)>256 or type(generation) is not int or generation<1:
        return
    db.execute("CREATE TABLE IF NOT EXISTS incident_concepts (incident TEXT,generation INTEGER,concept TEXT,PRIMARY KEY(incident,generation,concept))")
    db.execute("CREATE TABLE IF NOT EXISTS incident_retrieval_targets (incident TEXT,generation INTEGER,target_hash TEXT NOT NULL,PRIMARY KEY(incident,generation))")
    target=retrieval_target_hash(labels)
    existing=db.execute("SELECT target_hash FROM incident_retrieval_targets WHERE incident=? AND generation=?",(incident,generation)).fetchone()
    if existing is not None and existing[0]!=target:
        # Do not contaminate the original resource's symptoms with another target.
        return
    if target:
        db.execute("INSERT OR IGNORE INTO incident_retrieval_targets VALUES (?,?,?)",(incident,generation,target))
        # Never replace immutable episode identity with later mutable labels.
    for concept in symptom_concepts(labels):
        db.execute("INSERT OR IGNORE INTO incident_concepts VALUES (?,?,?)",(incident,generation,concept))

def retrieval_target_hash(labels):
    if not isinstance(labels,dict):
        return None
    instance=labels.get("instance")
    if not isinstance(instance,str) or not instance or len(instance)>128:
        return None
    selectors={}
    if labels.get("alertname")=="InfraOps Cloudflare tunnel unhealthy" and "tunnel_id" not in labels:
        return None
    for k in ("service","certificate_id","quick_app_id","controller_profile","infraops_action","tunnel_id","device","interface","resource","unit"):
        if k in labels:
            v=labels[k]
            if not isinstance(v,str) or not v or len(v)>128:
                return None
            if k=="tunnel_id":
                if not re.fullmatch(r"[a-fA-F0-9]{8}(?:-[a-fA-F0-9]{4}){3}-[a-fA-F0-9]{12}",v):
                    return None
                v=v.lower()
            selectors[k]=v
    return hashlib.sha256(json.dumps(["resource-v2",instance,selectors],sort_keys=True,separators=(",",":")).encode()).hexdigest()

def retrieve_related_incidents(database,labels,fingerprint,now=None,limit=5):
    now=time.time() if now is None else now
    query=set(symptom_concepts(labels))
    if not query:
        return []
    target=retrieval_target_hash(labels)
    if type(limit) is not int or not 1<=limit<=10:
        raise ValueError("Invalid retrieval limit")
    with closing(sqlite3.connect(database)) as db:
        tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"incident_concepts","resolver_outcomes"}<=tables:
            return []
        terminal_available="resolver_episodes" in tables
        target_available="incident_retrieval_targets" in tables
        proof_available={"resolver_memory","resolver_episodes","recovery_reservation_history"}<=tables
        if proof_available:
            required={"resolver_outcomes":{"operation","fingerprint"},"resolver_episodes":{"fingerprint","started","ended"},"resolver_memory":{"id","incident","fingerprint","runbook","evidence","created"},"recovery_reservation_history":{"incident","generation","dispatch","target","state","observed"}}
            proof_available=all(cols<={r[1] for r in db.execute("PRAGMA table_info("+table+")")} for table,cols in required.items())
        proof_sql="""(SELECT CASE WHEN COUNT(*)=1 THEN MAX(m.evidence) END
            FROM resolver_memory m
            JOIN resolver_episodes e ON e.incident=o.incident AND e.generation=o.generation
            JOIN resolver_outcomes v ON v.incident=e.incident AND v.generation=e.generation AND v.fingerprint=e.fingerprint
            JOIN recovery_reservation_history h ON h.incident=e.incident AND h.generation=e.generation AND h.dispatch=v.operation
            WHERE m.id=e.incident||':'||e.generation AND m.incident=e.incident AND m.fingerprint=e.fingerprint
            AND v.outcome='verified_repair' AND v.attempts=1 AND e.outcome='resolved'
            AND m.created BETWEEN e.started AND v.created AND v.created<=e.ended
            AND h.state='verified' AND h.observed>=e.ended AND h.observed<=:now
            AND NOT EXISTS (SELECT 1 FROM resolver_outcomes x WHERE x.incident=e.incident AND x.generation=e.generation
              AND (x.outcome IN ('escalated','observed_recovery') OR (x.operation IS NOT NULL AND x.operation<>v.operation)))
            AND CASE WHEN json_valid(m.evidence) THEN
              json_extract(m.evidence,'$.operation')=v.operation
              AND json_extract(m.evidence,'$.runbook')=m.runbook
              AND json_type(m.evidence,'$.independent_health')='true'
              AND h.target=CASE json_extract(m.evidence,'$.kind')
                WHEN 'ubuntu' THEN 'service:'||json_extract(m.evidence,'$.device')
                WHEN 'technitium' THEN 'service:'||json_extract(m.evidence,'$.device')
                WHEN 'docker' THEN 'docker:'||json_extract(m.evidence,'$.device')
                WHEN 'cloudflared' THEN 'docker:'||json_extract(m.evidence,'$.device')
                WHEN 'network' THEN 'network:'||json_extract(m.evidence,'$.device')
                WHEN 'plex' THEN 'maintenance:'||json_extract(m.evidence,'$.device')
                WHEN 'certificate' THEN 'maintenance:'||json_extract(m.evidence,'$.device')
                WHEN 'fibaro' THEN 'maintenance:'||json_extract(m.evidence,'$.device')
                WHEN 'wan' THEN 'maintenance:'||json_extract(m.evidence,'$.device') END
              ELSE 0 END)""" if proof_available else "NULL"
        # A single statement reads candidates and their complete episode history
        # from one SQLite snapshot. Correlated subqueries use episode indexes.
        terminal_sql="(SELECT e.outcome FROM resolver_episodes e WHERE e.incident=o.incident AND e.generation=o.generation)" if terminal_available else "NULL"
        target_sql="EXISTS (SELECT 1 FROM incident_retrieval_targets t WHERE t.incident=o.incident AND t.generation=o.generation AND t.target_hash=:target)" if target_available else "0"
        rows=db.execute("""
        WITH candidates AS (
            SELECT incident,generation,outcome,attempts,created
            FROM resolver_outcomes
            WHERE fingerprint<>:fingerprint AND created BETWEEN :oldest AND :now
              AND outcome IN ('verified_repair','observed_recovery','escalated')
            ORDER BY created DESC,incident,generation,outcome LIMIT 1000
        ), keys AS (
            SELECT DISTINCT incident,generation FROM candidates
        ), history AS (
            SELECT o.incident,o.generation,
                MAX(o.outcome='escalated') AS escalated,
                MAX(o.outcome='verified_repair') AND MAX(o.outcome='observed_recovery') AS conflicting
            FROM keys k JOIN resolver_outcomes o ON o.incident=k.incident AND o.generation=k.generation
            GROUP BY o.incident,o.generation
        ), metadata AS (
            SELECT o.incident,o.generation,
              (SELECT group_concat(c.concept) FROM incident_concepts c WHERE c.incident=o.incident AND c.generation=o.generation) AS concepts,
              """+terminal_sql+""" AS terminal,
              """+target_sql+""" AS same_target,
              """+proof_sql+""" AS repair_proof
            FROM keys o
        )
        SELECT c.incident,c.generation,c.outcome,c.attempts,c.created,m.concepts,
          CASE WHEN h.escalated THEN 'escalated' ELSE m.terminal END,
          m.same_target,h.conflicting,m.repair_proof
        FROM candidates c JOIN metadata m USING(incident,generation)
        JOIN history h USING(incident,generation)
        ORDER BY c.created DESC,c.incident,c.generation,c.outcome
        """,{"fingerprint":fingerprint,"oldest":now-90*86400,"now":now,"target":target}).fetchall()
    results=[]
    seen=set()
    # Ambiguous episodes must not be presented as clean verified historical results.
    ambiguous={(r[0],r[1]) for r in rows if r[2]=="escalated"}
    for incident,generation,outcome,attempts,stamp,raw,terminal,same_target,conflicting,proof in rows:
        key=(incident,generation)
        if key in seen or (key in ambiguous and outcome!="escalated"):
            continue
        seen.add(key)
        concepts=set((raw or "").split(","))&set(SYMPTOM_CONCEPTS)
        shared=query&concepts
        if not shared:
            continue
        score=len(shared)/len(query|concepts)
        # One generic symptom alone is insufficient to suggest a related episode.
        if len(shared)<2 or score<0.4:
            continue
        if terminal in ("escalated","superseded"):
            outcome="escalated"
        # Terminal classification is not independent proof of a successful repair.
        verified=outcome=="verified_repair" and terminal=="resolved" and attempts==1 and not conflicting and proof is not None
        results.append({"concepts":sorted(shared),"similarity":round(score,3),"outcome":outcome,"attempts":attempts,"observed":stamp,"same_target":bool(same_target),"terminal_verified":verified,"verification_status":"acknowledged_independent_health" if verified else "unconfirmed","conflicting_outcomes":bool(conflicting),"authority":"none"})
    return sorted(results,key=lambda r:(not r["same_target"],-r["similarity"],not r["terminal_verified"],-r["observed"]))[:limit]


def explain_retrieval_decision(selected,rejected,reason):
    """Explain why a historical strategy was selected or rejected. Never authorizes writes."""
    if reason not in ("selected_similar_verified","rejected_ambiguous","rejected_low_similarity","rejected_safety_gate","rejected_failed_attempt","rejected_prerequisite"):
        raise ValueError("Invalid retrieval decision reason")
    if selected is not None and not isinstance(selected,dict):
        raise ValueError("Invalid selected retrieval")
    if rejected is not None and not isinstance(rejected,list):
        raise ValueError("Invalid rejected retrieval")
    return {"selected":selected,"rejected":(rejected or [])[:10],"reason":reason,"authority":"none"}

def record_retrieval_decision(db,incident,generation,decision,now=None):
    now=time.time() if now is None else now
    if not isinstance(incident,str) or not incident or len(incident)>256 or type(generation) is not int or generation<1:
        raise ValueError("Invalid retrieval decision identity")
    if not isinstance(decision,dict) or decision.get("authority")!="none":
        raise ValueError("Invalid retrieval decision")
    payload=json.dumps({"reason":decision.get("reason"),"selected":decision.get("selected"),"rejected":decision.get("rejected"),"authority":"none"},sort_keys=True,separators=(",",":"))
    db.execute("""CREATE TABLE IF NOT EXISTS incident_retrieval_decisions (
        incident TEXT,generation INTEGER,observed REAL NOT NULL,payload TEXT NOT NULL,PRIMARY KEY(incident,generation,observed))""")
    db.execute("INSERT OR IGNORE INTO incident_retrieval_decisions VALUES (?,?,?,?)",(incident,generation,now,payload))
    db.execute("DELETE FROM incident_retrieval_decisions WHERE incident=? AND generation=? AND observed <= (SELECT COALESCE(MAX(observed),0)-86400 FROM incident_retrieval_decisions WHERE incident=? AND generation=?)",(incident,generation,incident,generation))

def legacy_retrieval_target_hash(labels):
    if retrieval_target_hash(labels) is None:
        return None
    selectors={k:labels[k] for k in ("service","certificate_id","quick_app_id","controller_profile","infraops_action") if k in labels}
    return hashlib.sha256(json.dumps([labels["instance"],selectors],sort_keys=True,separators=(",",":")).encode()).hexdigest()


def migrate_retrieval_identities(db,now,limit):
    """Upgrade only current terminal episodes with matching original identity.
    Newly introduced selectors cannot be inferred from a V1 digest.
    """
    db.execute("CREATE TABLE IF NOT EXISTS incident_identity_migrations(incident TEXT,generation INTEGER,old_hash TEXT NOT NULL,new_hash TEXT,status TEXT NOT NULL,observed REAL NOT NULL,PRIMARY KEY(incident,generation))")
    rows=db.execute("""SELECT t.incident,t.generation,t.target_hash,c.fingerprint,i.event
      FROM incident_retrieval_targets t JOIN resolver_cases c ON c.id=t.incident AND c.generation=t.generation
      JOIN incidents i ON i.id=c.id
      JOIN resolver_episodes e ON e.incident=c.id AND e.generation=c.generation AND e.fingerprint=c.fingerprint
      WHERE e.ended BETWEEN ? AND ? AND e.outcome IN ('resolved','escalated','superseded')
      AND EXISTS (SELECT 1 FROM resolver_outcomes o WHERE o.incident=c.id AND o.generation=c.generation AND o.fingerprint=c.fingerprint)
      AND NOT EXISTS (SELECT 1 FROM incident_identity_migrations m WHERE m.incident=t.incident AND m.generation=t.generation)
      ORDER BY e.ended DESC,t.incident LIMIT ?""",(now-90*86400,now,limit)).fetchall()
    stats={"examined":len(rows),"migrated":0,"already_current":0,"unconfirmed":0}
    for incident,generation,old,fingerprint,raw in rows:
        status="unconfirmed"
        new=None
        try:
            event=json.loads(raw)
            labels=event.get("labels")
            if event.get("id")==incident and event.get("fingerprint")==fingerprint:
                current=retrieval_target_hash(labels)
                if current and old==current:
                    status="already_current"
                    new=current
                elif current and old==legacy_retrieval_target_hash(labels) and not any(k in labels for k in ("tunnel_id","device","interface","resource","unit")):
                    changed=db.execute("UPDATE incident_retrieval_targets SET target_hash=? WHERE incident=? AND generation=? AND target_hash=?",(current,incident,generation,old)).rowcount
                    if changed==1:
                        status="migrated"
                        new=current
        except (ValueError,TypeError,AttributeError,KeyError):
            pass
        db.execute("INSERT INTO incident_identity_migrations VALUES (?,?,?,?,?,?)",(incident,generation,old,new,status,now))
        stats[status]+=1
    return stats


def incident_retrieval_backfill(database,now=None,limit=100):
    """Bounded, resumable indexing of only the currently stored episode.
    Older generations lack immutable event labels and cannot safely be inferred.
    No outcome, incident, or episode records are modified.
    """
    now=time.time() if now is None else now
    if type(limit) is not int or not 1<=limit<=500:
        raise ValueError("Invalid backfill limit")
    stats={"examined":0,"indexed":0,"skipped":0}
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"incidents","resolver_cases","resolver_episodes","resolver_outcomes"}<=tables:
            return stats
        db.execute("CREATE INDEX IF NOT EXISTS idx_retrieval_outcomes_created ON resolver_outcomes(created DESC)")
        db.execute("CREATE INDEX IF NOT EXISTS idx_retrieval_outcomes_episode ON resolver_outcomes(incident,generation,outcome)")
        db.execute("CREATE TABLE IF NOT EXISTS incident_retrieval_backfill (incident TEXT,generation INTEGER,status TEXT NOT NULL,PRIMARY KEY(incident,generation))")
        db.execute("CREATE TABLE IF NOT EXISTS incident_retrieval_targets (incident TEXT,generation INTEGER,target_hash TEXT NOT NULL,PRIMARY KEY(incident,generation))")
        migrate_retrieval_identities(db,now,limit)
        rows=db.execute("""SELECT c.id,c.generation,c.fingerprint,i.event
          FROM resolver_cases c JOIN incidents i ON i.id=c.id
          JOIN resolver_episodes e ON e.incident=c.id AND e.generation=c.generation AND e.fingerprint=c.fingerprint
          WHERE e.ended BETWEEN ? AND ? AND e.outcome IN ('resolved','escalated','superseded')
          AND EXISTS (SELECT 1 FROM resolver_outcomes o WHERE o.incident=c.id AND o.generation=c.generation AND o.fingerprint=c.fingerprint)
          AND NOT EXISTS (SELECT 1 FROM incident_retrieval_targets t WHERE t.incident=c.id AND t.generation=c.generation)
          AND NOT EXISTS (SELECT 1 FROM incident_retrieval_backfill b WHERE b.incident=c.id AND b.generation=c.generation)
          ORDER BY e.ended DESC,c.id LIMIT ?""",(now-90*86400,now,limit)).fetchall()
        for incident,generation,fingerprint,raw in rows:
            stats["examined"]+=1
            status="skipped"
            try:
                event=json.loads(raw)
                labels=event.get("labels")
                if event.get("id")==incident and event.get("fingerprint")==fingerprint and retrieval_target_hash(labels):
                    record_incident_concepts(db,incident,generation,labels)
                    status="indexed"
            except (ValueError,TypeError,AttributeError):
                pass
            db.execute("INSERT INTO incident_retrieval_backfill VALUES (?,?,?)",(incident,generation,status))
            stats[status]+=1
    return stats
