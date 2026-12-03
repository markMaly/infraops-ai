"""Local retrieval of related incident outcomes using a bounded symptom vocabulary.

Only curated concepts are indexed, never raw report text, credentials, addresses
or arbitrary labels. Similarity is diagnostic evidence, not execution authority.
"""
import re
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
    for concept in symptom_concepts(labels):
        db.execute("INSERT OR IGNORE INTO incident_concepts VALUES (?,?,?)",(incident,generation,concept))

def retrieve_related_incidents(database,labels,fingerprint,now=None,limit=5):
    now=time.time() if now is None else now
    query=set(symptom_concepts(labels))
    if not query:
        return []
    if type(limit) is not int or not 1<=limit<=10:
        raise ValueError("Invalid retrieval limit")
    with closing(sqlite3.connect(database)) as db:
        tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not {"incident_concepts","resolver_outcomes"}<=tables:
            return []
        rows=db.execute("""
        SELECT o.incident,o.generation,o.outcome,o.attempts,o.created,
          (SELECT group_concat(c.concept) FROM incident_concepts c WHERE c.incident=o.incident AND c.generation=o.generation)
        FROM resolver_outcomes o
        WHERE o.fingerprint<>? AND o.created BETWEEN ? AND ?
          AND o.outcome IN ('verified_repair','observed_recovery','escalated')
        ORDER BY o.created DESC LIMIT 1000
        """,(fingerprint,now-90*86400,now)).fetchall()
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
        results.append({"concepts":sorted(shared),"similarity":round(score,3),"outcome":outcome,"attempts":attempts,"observed":stamp,"authority":"none"})
    return sorted(results,key=lambda r:(-r["similarity"],r["outcome"]!="verified_repair",-r["observed"]))[:limit]
