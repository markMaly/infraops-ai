"""Bounded local evidence retrieval; never a source of write authority."""
import sqlite3
import time
import json
from contextlib import closing

def infrastructure_knowledge(database,fingerprint,device=None,now=None):
    now=time.time() if now is None else now
    result={"schema_version":1,"authority":"none","outcomes":[],"verified_repairs":[],"topology":[],"configuration_changes":[]}
    with closing(sqlite3.connect(database)) as db:
        tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "resolver_outcomes" in tables:
            rows=db.execute("SELECT outcome,attempts,created FROM resolver_outcomes WHERE fingerprint=? ORDER BY created DESC LIMIT 10",(fingerprint,))
            result["outcomes"]=[{"outcome":o,"attempts":a,"observed":t} for o,a,t in rows if o in ("verified_repair","observed_recovery","escalated")]
        if {"resolver_memory","resolver_outcomes"}<=tables:
            rows=db.execute("SELECT m.runbook,m.created,m.evidence FROM resolver_memory m WHERE m.fingerprint=? AND EXISTS (SELECT 1 FROM resolver_outcomes o WHERE o.incident=m.incident AND o.fingerprint=m.fingerprint AND o.outcome='verified_repair' AND m.id=o.incident||':'||o.generation) ORDER BY m.created DESC LIMIT 5",(fingerprint,))
            for runbook,stamp,raw in rows:
                if runbook=="service_start":
                    try:
                        proof=json.loads(raw)
                        if proof.get("independent_health") is True and proof.get("operation") and proof.get("kind") in ("ubuntu","technitium","docker","network"):
                            result["verified_repairs"].append({"runbook":runbook,"observed":stamp,"kind":proof["kind"],"independent_health":True})
                    except (ValueError,TypeError,AttributeError):
                        pass
                    continue
                if runbook!="alloy_start":
                    continue
                try:
                    proof=json.loads(raw)
                    if proof.get("running") is not True:
                        continue
                    sample=proof.get("sample")
                    if not isinstance(sample,list) or len(sample)<2 or sample[0]!=1:
                        continue
                except (ValueError,TypeError,AttributeError):
                    continue
                result["verified_repairs"].append({"runbook":runbook,"observed":stamp,"running":True,"prometheus_healthy":True})
        if isinstance(device,str) and 0<len(device)<=128:
            if "topology_observations" in tables:
                rows=db.execute("SELECT device,relation,peer,source,observed FROM topology_observations WHERE (device=? OR peer=? OR substr(device,1,length(?)+1)=?||'/') AND observed BETWEEN ? AND ? ORDER BY observed DESC LIMIT 20",(device,device,device,device,now-3600,now+5))
                result["topology"]=[dict(zip(("device","relation","peer","source","observed"),row)) for row in rows]
            if "config_drift_events" in tables:
                rows=db.execute("SELECT added,removed,first_observed FROM config_drift_events WHERE device=? AND changed=1 AND first_observed BETWEEN ? AND ? ORDER BY first_observed DESC LIMIT 10",(device,now-86400,now))
                result["configuration_changes"]=[dict(zip(("added","removed","first_observed"),row)) for row in rows]
    return result

def knowledge_prompt_context(context,max_chars=10000):
    """Keep JSON valid while trimming lower-priority evidence."""
    data=dict(context)
    for name in ("outcomes","verified_repairs","topology","configuration_changes","jira_references","root_cause_candidates","similar_incidents","monitoring_evidence"):
        if name in data:
            data[name]=list(data[name])
    while True:
        encoded=json.dumps(data,ensure_ascii=True,separators=(",",":"))
        if len(encoded)<=max_chars:
            return encoded
        for key in ("topology","jira_references","configuration_changes","similar_incidents","root_cause_candidates","outcomes","verified_repairs","monitoring_evidence"):
            if data.get(key):
                data[key].pop()
                break
        else:
            return '{"authority":"none","truncated":true}'
