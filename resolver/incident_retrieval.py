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
    if target:
        db.execute("INSERT OR IGNORE INTO incident_retrieval_targets VALUES (?,?,?)",(incident,generation,target))
    for concept in symptom_concepts(labels):
        db.execute("INSERT OR IGNORE INTO incident_concepts VALUES (?,?,?)",(incident,generation,concept))

def retrieval_target_hash(labels):
    if not isinstance(labels,dict):
        return None
    instance=labels.get("instance")
    if not isinstance(instance,str) or not instance or len(instance)>128:
        return None
    selectors={}
    for k in ("service","certificate_id","quick_app_id","controller_profile","infraops_action"):
        if k in labels:
            v=labels[k]
            if not isinstance(v,str) or not v or len(v)>128:
                return None
            selectors[k]=v
    return hashlib.sha256(json.dumps([instance,selectors],sort_keys=True,separators=(",",":")).encode()).hexdigest()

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
        rows=db.execute("""
        SELECT o.incident,o.generation,o.outcome,o.attempts,o.created,
          (SELECT group_concat(c.concept) FROM incident_concepts c WHERE c.incident=o.incident AND c.generation=o.generation)
        FROM resolver_outcomes o
        WHERE o.fingerprint<>? AND o.created BETWEEN ? AND ?
          AND o.outcome IN ('verified_repair','observed_recovery','escalated')
        ORDER BY o.created DESC LIMIT 1000
        """,(fingerprint,now-90*86400,now)).fetchall()
        verdicts={}
        matches=set()
        conflicts=set()
        for incident,generation in set(r[:2] for r in rows):
            key=(incident,generation)
            if target and target_available and db.execute("SELECT 1 FROM incident_retrieval_targets WHERE incident=? AND generation=? AND target_hash=?",(incident,generation,target)).fetchone():
                matches.add(key)
            if terminal_available:
                episode=db.execute("SELECT outcome FROM resolver_episodes WHERE incident=? AND generation=?",(incident,generation)).fetchone()
                verdicts[key]=episode[0] if episode else None
            # Query complete episode history independently of the bounded candidate scan.
            kinds={r[0] for r in db.execute("SELECT DISTINCT outcome FROM resolver_outcomes WHERE incident=? AND generation=?",(incident,generation))}
            if "escalated" in kinds:
                verdicts[key]="escalated"
            if "verified_repair" in kinds and "observed_recovery" in kinds:
                conflicts.add(key)
    results=[]
    seen=set()
    # Ambiguous episodes must not be presented as clean verified historical results.
    ambiguous={(r[0],r[1]) for r in rows if r[2]=="escalated"}
    for incident,generation,outcome,attempts,stamp,raw in rows:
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
        terminal=verdicts.get(key)
        if terminal in ("escalated","superseded"):
            outcome="escalated"
        # Terminal classification is not independent proof of a successful repair.
        verified=outcome=="verified_repair" and terminal=="resolved" and attempts==1 and key not in conflicts
        results.append({"concepts":sorted(shared),"similarity":round(score,3),"outcome":outcome,"attempts":attempts,"observed":stamp,"same_target":key in matches,"terminal_verified":verified,"conflicting_outcomes":key in conflicts,"authority":"none"})
    return sorted(results,key=lambda r:(not r["same_target"],-r["similarity"],not r["terminal_verified"],-r["observed"]))[:limit]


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
        db.execute("CREATE TABLE IF NOT EXISTS incident_retrieval_backfill (incident TEXT,generation INTEGER,status TEXT NOT NULL,PRIMARY KEY(incident,generation))")
        db.execute("CREATE TABLE IF NOT EXISTS incident_retrieval_targets (incident TEXT,generation INTEGER,target_hash TEXT NOT NULL,PRIMARY KEY(incident,generation))")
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
