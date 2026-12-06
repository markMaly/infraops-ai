"""Bounded deterministic RCA hypotheses. Scores are ordinal, not probabilities."""
import hashlib
import json
import math
import re
import sqlite3
import time
from contextlib import closing

RCA_DIRECT={
    ("wan_recovery","dns_failure_suspected"):("dns_path_failure","wan_probe"),
    ("wan_recovery","primary_path_failed_backup_observed_healthy"):("primary_wan_failure","wan_probe"),
    ("nas_recovery","storage_warning"):("storage_health_failure","storage_metrics"),
    ("fibaro_recovery","upstream_dependency_failed"):("integration_dependency_failure","dependency_probe"),
    ("cloudflare_recovery","origin_unhealthy"):("origin_failure","origin_probe"),
    ("cloudflare_recovery","public_dns_failure"):("public_dns_failure","dns_probe"),
    ("cloudflare_recovery","public_tls_failure"):("tls_failure","tls_probe"),
    ("certificate_health","expired"):("tls_failure","certificate_validation"),
    ("certificate_health","hostname_mismatch"):("tls_failure","certificate_validation"),
    ("certificate_health","chain_untrusted"):("tls_failure","certificate_validation"),
    ("network_recovery","physical_link_down"):("physical_link_failure","router_observation"),
    ("network_recovery","administratively_disabled"):("administrative_link_state","router_observation"),
}

def rca_assess(context,drift,recurrence):
    candidates={}
    def add(kind,source,weight):
        row=candidates.setdefault(kind,{})
        row[source]=max(weight,row.get(source,0))
    for (key,status),(kind,source) in RCA_DIRECT.items():
        value=context.get(key)
        if isinstance(value,dict) and value.get("status")==status:
            add(kind,source,2)
    if any(isinstance(c,dict) and c.get("reason")=="enrolled_upstream_dependency" for c in context.get("root_cause_candidates",[])[:5]):
        add("upstream_dependency_failure","topology_correlation",1)
    if any(isinstance(d,dict) and type(d.get("first_observed")) in (int,float) and math.isfinite(d["first_observed"]) for d in drift[:10]):
        add("configuration_change_candidate","backup_comparison",1)
    for row in context.get("monitoring_evidence",[])[:30]:
        if not isinstance(row,dict):
            continue
        if row.get("source")=="capacity" and row.get("status")=="threshold_exceeded":
            add("capacity_pressure","capacity_metrics",2)
        elif row.get("source")=="nas" and row.get("status")=="health_warning":
            add("storage_health_failure","storage_metrics",2)
    logs=context.get("log_evidence",{})
    if isinstance(logs,dict) and logs.get("status")=="observed":
        mapping={"memory_pressure":"memory_pressure","process_crash":"process_crash","storage_capacity":"capacity_pressure","storage_io":"storage_io","dns_failure":"dns_failure","link_failure":"physical_link_failure","tls_failure":"tls_failure","authentication_failure":"authentication_failure"}
        for row in logs.get("patterns",[])[:8]:
            if isinstance(row,dict) and row.get("category") in mapping and type(row.get("before_onset")) is int and row["before_onset"]>0:
                add(mapping[row["category"]],"loki_pattern",1)
    metrics=context.get("metric_evidence",{})
    temporal=[]
    allowed={"cpu_pressure":"cpu_pressure","memory_pressure":"memory_pressure","storage_capacity":"capacity_pressure","storage_io":"storage_io","link_failure":"physical_link_failure","dns_failure":"dns_failure"}
    if isinstance(metrics,dict) and metrics.get("status")=="observed":
        for row in metrics.get("metrics",[])[:6]:
            if not isinstance(row,dict) or row.get("category") not in allowed:
                continue
            kind=allowed[row["category"]]
            if row.get("status")=="pre_onset_anomaly":
                # Capacity and storage health gauges may share exporter evidence:
                # cap the same metric source rather than artificially multiply scores.
                add(kind,"capacity_metrics" if kind=="capacity_pressure" else "temporal_metric",2)
                temporal.append({"hypothesis":kind,"relation":"preceded_observation"})
            elif row.get("status")=="post_onset_anomaly":
                temporal.append({"hypothesis":kind,"relation":"followed_observation"})
    # Repeated symptoms and successful repairs do not independently establish cause.
    history={"recurring":recurrence is True,"similar_episode_count":min(10,len(context.get("similar_incidents",[]))),"verified_repair_count":min(5,len(context.get("verified_repairs",[])))}
    result=[]
    for kind,evidence in candidates.items():
        score=sum(evidence.values())
        result.append({"hypothesis":kind,"evidence_sources":sorted(evidence),"score":score,"confidence":"supported_candidate" if score>=3 else "candidate","confirmed":False,"authority":"none"})
    return {"hypotheses":sorted(result,key=lambda r:(-r["score"],r["hypothesis"]))[:10],"history":history,"temporal_evidence":temporal,"authority":"none","automatic_write":False}

def rca_store(database,incident,generation,assessment,now=None):
    now=time.time() if now is None else now
    if not isinstance(incident,str) or not 1<=len(incident)<=256 or type(generation) is not int or generation<1:
        raise ValueError("Invalid incident identity")
    raw=json.dumps(assessment,sort_keys=True,separators=(",",":"),allow_nan=False)
    if len(raw)>16000:
        raise ValueError("RCA assessment exceeds limit")
    digest=hashlib.sha256(raw.encode()).hexdigest()
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS rca_assessments(incident TEXT,generation INTEGER,digest TEXT,observed REAL,result TEXT,PRIMARY KEY(incident,generation,digest))")
        case=db.execute("SELECT generation FROM resolver_cases WHERE id=?",(incident,)).fetchone()
        if not case or case[0]!=generation:
            return False
        return db.execute("INSERT OR IGNORE INTO rca_assessments VALUES (?,?,?,?,?)",(incident,generation,digest,now,raw)).rowcount==1

def rca_history(database,incident,generation):
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='rca_assessments'").fetchone():
            return []
        rows=db.execute("SELECT observed,result FROM rca_assessments WHERE incident=? AND generation=? ORDER BY observed DESC LIMIT 10",(incident,generation)).fetchall()
    return [{"observed":t,"assessment":json.loads(raw)} for t,raw in rows]

def hypothesis_competition(assessment,observations=None):
    """Keep multiple hypotheses alive with supporting/contradictory evidence. Never authorizes recovery."""
    if not isinstance(assessment,dict) or assessment.get("authority")!="none":
        raise ValueError("Invalid RCA assessment")
    observations=observations if isinstance(observations,list) else []
    competing=[]
    for hyp in assessment.get("hypotheses",[])[:10]:
        if not isinstance(hyp,dict) or not isinstance(hyp.get("hypothesis"),str):
            continue
        support=list(hyp.get("evidence_sources",[]))[:8]
        contradict=[]
        needed=[]
        expected=[]
        name=hyp["hypothesis"]
        for obs in observations[:30]:
            if not isinstance(obs,dict):
                continue
            status=obs.get("status")
            check=obs.get("check")
            if name in ("physical_link_failure","administrative_link_state") and check=="network_link" and status in ("link_running","observed_normal","healthy"):
                contradict.append({"check":check,"status":status,"relation":"contradicts"})
            if name.endswith("_failure") or name.endswith("_pressure"):
                expected.append({"check":check or "independent_health","expect":"unhealthy"})
            if status=="unknown":
                needed.append({"check":check or "application","reason":"missing_observation"})
        competing.append({
            "hypothesis":name,
            "supporting_evidence":support,
            "contradictory_evidence":contradict[:8],
            "confidence":hyp.get("confidence","candidate"),
            "score":hyp.get("score",0),
            "required_observations":needed[:5],
            "expected_symptoms":expected[:5],
            "potential_root_cause":name,
            "confirmed":False,
            "authority":"none",
        })
    distinguishing=[]
    open_checks=sorted({n["check"] for c in competing for n in c["required_observations"] if isinstance(n.get("check"),str)})
    for check in open_checks[:5]:
        covers=sum(1 for c in competing if any(n.get("check")==check for n in c["required_observations"]))
        distinguishing.append({"check":check,"hypotheses_separated":covers,"reason":"information_gain"})
    return {"hypotheses":competing,"distinguishing_diagnostics":distinguishing,"automatic_write":False,"authority":"none"}
