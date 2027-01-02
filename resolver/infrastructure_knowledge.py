"""Bounded local evidence retrieval; never a source of write authority."""
import sqlite3
import time
import json
from contextlib import closing
from .topology_memory import ensure_topology_observation_schema, topology_neighbor_table

REPAIR_RUNBOOKS={
    "ubuntu":"linux_service_start",
    "technitium":"technitium_service_start",
    "docker":"docker_container_start",
    "network":"routeros_access_port_enable",
    "plex":"plex_start",
    "certificate":"certificate_renewal",
    "fibaro":"fibaro_quick_app_restart",
    "wan":"wan_controller_enable",
    "cloudflared":"cloudflared_container_start",
}

REPAIR_RESTART_RUNBOOKS={"ubuntu":"linux_service_restart","technitium":"technitium_service_restart"}

def repair_runbook_classification(kind,action=None):
    if not isinstance(kind,str):
        return "unclassified"
    if kind in REPAIR_RESTART_RUNBOOKS:
        if action=="restart":
            return REPAIR_RESTART_RUNBOOKS[kind]
        if action!="start":
            return "unclassified"
    return REPAIR_RUNBOOKS.get(kind,"unclassified")

def knowledge_graph_projection(fingerprint,knowledge,device=None):
    """Bounded adjacency over an existing knowledge bag. Not an authorization graph."""
    if not isinstance(fingerprint,str) or not fingerprint:
        raise ValueError("Invalid knowledge fingerprint")
    knowledge=knowledge if isinstance(knowledge,dict) else {}
    nodes={"incident:"+fingerprint:{"kind":"incident_fingerprint","id":"incident:"+fingerprint}}
    edges=[]
    for item in knowledge.get("outcomes",[]):
        node="outcome:"+item["outcome"]+":"+str(int(item["observed"]))
        nodes[node]={"kind":"outcome","id":node,"outcome":item["outcome"]}
        edges.append({"source":"incident:"+fingerprint,"target":node,"kind":"has_outcome","confidence":"observed"})
    for item in knowledge.get("verified_repairs",[]):
        node="repair:"+item.get("runbook","unknown")
        nodes[node]={"kind":"verified_repair","id":node,"runbook":item.get("runbook")}
        edges.append({"source":"incident:"+fingerprint,"target":node,"kind":"verified_repair","confidence":"terminal_verified" if item.get("terminal_verified") else "unconfirmed"})
    for item in knowledge.get("topology",[]):
        node="device:"+item["device"]
        peer="device:"+item["peer"]
        nodes[node]={"kind":"device","id":node}
        nodes[peer]={"kind":"device","id":peer}
        edges.append({"source":node,"target":peer,"kind":item.get("relation","topology"),"confidence":"observational","source_system":item.get("source"),"observed":item.get("observed")})
    for item in knowledge.get("configuration_changes",[]):
        node="config:"+str(int(item["first_observed"]))
        nodes[node]={"kind":"configuration_change","id":node}
        if isinstance(device,str):
            edges.append({"source":"device:"+device,"target":node,"kind":"config_drift","confidence":"backup_metadata"})
    return {"schema_version":1,"nodes":sorted(nodes.values(),key=lambda n:n["id"]),"edges":edges[:100],"authority":"none"}

def infrastructure_knowledge(database,fingerprint,device=None,now=None):
    now=time.time() if now is None else now
    result={"schema_version":1,"authority":"none","outcomes":[],"verified_repairs":[],"topology":[],"configuration_changes":[]}
    with closing(sqlite3.connect(database)) as db:
        tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "resolver_outcomes" in tables:
            rows=db.execute("SELECT outcome,attempts,created FROM resolver_outcomes WHERE fingerprint=? ORDER BY created DESC LIMIT 10",(fingerprint,))
            result["outcomes"]=[{"outcome":o,"attempts":a,"observed":t} for o,a,t in rows if o in ("verified_repair","observed_recovery","escalated")]
        if {"resolver_memory","resolver_outcomes","resolver_episodes"}<=tables:
            # Only terminal, single-attempt, nonconflicting repairs with matching
            # operation proof are eligible. Never expose raw device or operation IDs.
            columns={r[1] for r in db.execute("PRAGMA table_info(resolver_outcomes)")}
            if "operation" in columns:
                rows=db.execute("""SELECT m.runbook,m.created,m.evidence,o.operation,e.started,e.ended
                    FROM resolver_memory m JOIN resolver_outcomes o
                    ON o.incident=m.incident AND o.fingerprint=m.fingerprint AND m.id=o.incident||':'||o.generation
                    JOIN resolver_episodes e ON e.incident=o.incident AND e.generation=o.generation AND e.fingerprint=o.fingerprint
                    WHERE m.fingerprint=? AND o.outcome='verified_repair' AND o.attempts=1
                    AND o.operation IS NOT NULL AND o.operation<>'' AND e.outcome='resolved'
                    AND e.ended IS NOT NULL AND m.created BETWEEN e.started AND e.ended
                    AND e.ended BETWEEN ? AND ?
                    AND NOT EXISTS (SELECT 1 FROM resolver_outcomes x WHERE x.incident=o.incident AND x.generation=o.generation
                    AND (x.outcome IN ('escalated','observed_recovery') OR (x.operation IS NOT NULL AND x.operation<>o.operation)))
                    ORDER BY m.created DESC LIMIT 50""",(fingerprint,now-90*86400,now)).fetchall()
                for runbook,stamp,raw,operation,started,ended in rows:
                    try:
                        proof=json.loads(raw)
                        if not isinstance(proof,dict) or proof.get("operation")!=operation or proof.get("runbook")!=runbook:
                            continue
                        entry={"runbook":runbook,"observed":stamp,"terminal_verified":True,"attempts":1,"authority":"none"}
                        if runbook=="service_start" or runbook in REPAIR_RUNBOOKS.values() or runbook in REPAIR_RESTART_RUNBOOKS.values() or runbook=="unclassified":
                            kind=proof.get("kind")
                            classification=repair_runbook_classification(kind,proof.get("service_action"))
                            if proof.get("independent_health") is not True or not isinstance(kind,str) or kind not in set(REPAIR_RUNBOOKS)|{"maintenance"}:
                                continue
                            # Old service rows were classified by device kind alone; do not infer start or restart.
                            legacy_service=kind in REPAIR_RESTART_RUNBOOKS and proof.get("service_action") is None and runbook in ("service_start",REPAIR_RUNBOOKS[kind],"unclassified")
                            if not legacy_service and runbook!="service_start" and runbook!=classification:
                                continue
                            if kind in REPAIR_RESTART_RUNBOOKS and proof.get("service_action") not in (None,"start","restart"):
                                continue
                            entry.update(kind=kind,independent_health=True,runbook=classification,classification_status="legacy_unclassified" if classification=="unclassified" else "classified")
                        elif runbook=="alloy_start":
                            sample=proof.get("sample")
                            if proof.get("running") is not True or not isinstance(sample,list) or len(sample)<2 or type(sample[0]) not in (int,float) or sample[0]!=1 or type(sample[1]) not in (int,float) or not started<=sample[1]<=ended:
                                continue
                            entry.update(running=True,prometheus_healthy=True)
                        else:
                            continue
                        result["verified_repairs"].append(entry)
                        if len(result["verified_repairs"])>=5:
                            break
                    except (ValueError,TypeError,AttributeError):
                        continue
        if isinstance(device,str) and 0<len(device)<=128:
            ensure_topology_observation_schema(database)
            neighbor = topology_neighbor_table(db)
            if neighbor:
                rows=db.execute("SELECT device,relation,peer,source,observed FROM %s WHERE (device=? OR peer=? OR substr(device,1,length(?)+1)=?||'/') AND observed BETWEEN ? AND ? ORDER BY observed DESC LIMIT 20" % neighbor,(device,device,device,device,now-3600,now+5))
                result["topology"]=[dict(zip(("device","relation","peer","source","observed"),row)) for row in rows]
            if "config_drift_events" in tables:
                rows=db.execute("SELECT added,removed,first_observed FROM config_drift_events WHERE device=? AND changed=1 AND first_observed BETWEEN ? AND ? ORDER BY first_observed DESC LIMIT 10",(device,now-86400,now))
                result["configuration_changes"]=[dict(zip(("added","removed","first_observed"),row)) for row in rows]
    bag={k:result[k] for k in ("outcomes","verified_repairs","topology","configuration_changes")}
    result["knowledge_graph"]=knowledge_graph_projection(fingerprint,bag,device) if any(bag.values()) else {"schema_version":1,"nodes":[],"edges":[],"authority":"none"}
    return result

def knowledge_prompt_context(context,max_chars=10000):
    """Keep JSON valid while trimming lower-priority evidence."""
    data=dict(context)
    for name in ("outcomes","verified_repairs","topology","configuration_changes","jira_references","root_cause_candidates","similar_incidents","heuristic_correlations","knowledge_recommendations","monitoring_evidence"):
        if name in data:
            data[name]=list(data[name])
    while True:
        encoded=json.dumps(data,ensure_ascii=True,separators=(",",":"))
        if len(encoded)<=max_chars:
            return encoded
        for key in ("topology","jira_references","configuration_changes","similar_incidents","heuristic_correlations","knowledge_recommendations","root_cause_candidates","outcomes","verified_repairs","monitoring_evidence"):
            if data.get(key):
                data[key].pop()
                break
        else:
            return '{"authority":"none","truncated":true}'
