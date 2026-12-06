"""Read-only digital twin projection. Observations and enrolled dependencies stay separate."""
import os
import json
import sqlite3
import hashlib
import time
from contextlib import closing
from .change_impact import change_impact,redundancy_enrollment,redundant_change_impact,dependency_edge_kinds
from .topology_graph import topology_graph_snapshot,topology_graph_at
from .topology_memory import enrolled_infrastructure_observations

def digital_twin_snapshot(database):
    try:
        enrolled_infrastructure_observations(database)
    except Exception:
        pass
    graph=topology_graph_snapshot(database)
    try:
        dependencies=json.loads(os.environ.get("INFRAOPS_DEPENDENCIES","{}"))
        critical=json.loads(os.environ.get("INFRAOPS_CRITICAL_DEVICES","[]"))
        management=json.loads(os.environ.get("INFRAOPS_MANAGEMENT_DEVICES","[]"))
        groups=json.loads(os.environ.get("INFRAOPS_REDUNDANT_DEPENDENCIES","{}"))
        combined=redundancy_enrollment(dependencies,groups)
        # Validate graph even when it contains no enrolled target.
        change_impact("validation-probe",dependencies,critical,management,"service")
    except (ValueError,TypeError):
        return {**graph,"dependency_status":"invalid","dependency_history":dependency_memory_history(database),"dependencies":[],"enrolled_devices":[],"active_alerts":{},"authority":"none"}
    devices=set(combined)|{p for parents in combined.values() for p in parents}
    alerts={}
    try:
        aliases=json.loads(os.environ.get("INFRAOPS_ALERT_DEVICE_MAP","{}"))
        if not isinstance(aliases,dict):
            raise ValueError("Invalid alias inventory")
        with closing(sqlite3.connect(database)) as db:
            rows=db.execute("SELECT c.phase,i.event FROM resolver_cases c JOIN incidents i ON i.id=c.id WHERE c.grafana='firing' LIMIT 200").fetchall()
        for phase,raw in rows:
            instance=json.loads(raw).get("labels",{}).get("instance")
            target=aliases.get(instance) if isinstance(instance,str) else None
            if isinstance(target,str) and target in devices:
                alerts[target]=alerts.get(target,0)+1
    except (ValueError,TypeError,AttributeError,sqlite3.Error):
        alerts={}
    try:
        edge_kinds=json.loads(os.environ.get("INFRAOPS_DEPENDENCY_EDGE_KINDS","{}"))
        typed=[{**edge,"confidence":"administrator_enrolled"} for edge in dependency_edge_kinds(dependencies,edge_kinds or None)]
    except (ValueError,TypeError):
        typed=[{"source":parent,"target":device,"kind":"enrolled_dependency","confidence":"administrator_enrolled"} for device in sorted(dependencies) for parent in sorted(set(dependencies[device]))]
    return {**graph,"dependency_status":"enrolled" if devices else "not_configured","dependency_history":dependency_memory_history(database),"redundant_dependencies":groups,"dependencies":typed,"enrolled_devices":sorted(devices),"critical_devices":sorted(set(critical)),"management_devices":sorted(set(management)),"active_alerts":alerts,"authority":"none"}

def digital_twin_at(database, at, max_age=3600):
    """Historical twin slice. Never upgrades observational edges to physical confirmation."""
    snap=topology_graph_at(database,at,max_age=max_age)
    live=digital_twin_snapshot(database)
    return {**snap,"dependency_status":live.get("dependency_status"),"dependencies":live.get("dependencies",[]),"enrolled_devices":live.get("enrolled_devices",[]),"critical_devices":live.get("critical_devices",[]),"management_devices":live.get("management_devices",[]),"active_alerts":{},"historical":True,"physical_attachment_verified":False,"authority":"none"}

def simulate_twin_change(target,scope):
    dependencies=json.loads(os.environ.get("INFRAOPS_DEPENDENCIES","{}"))
    critical=json.loads(os.environ.get("INFRAOPS_CRITICAL_DEVICES","[]"))
    management=json.loads(os.environ.get("INFRAOPS_MANAGEMENT_DEVICES","[]"))
    groups=json.loads(os.environ.get("INFRAOPS_REDUNDANT_DEPENDENCIES","{}"))
    return {**redundant_change_impact(target,dependencies,critical,management,scope,groups),"simulation_only":True}


def dependency_memory_record(database,dependencies,critical,management,now=None,*,groups=None):
    """Version administrator enrollment, never promote observed topology to policy."""
    change_impact("validation-probe",dependencies,critical,management,"service")
    groups={} if groups is None else groups
    redundancy_enrollment(dependencies,groups)
    now=time.time() if now is None else now
    import math
    if type(now) not in (int,float) or not math.isfinite(now) or now<0:
        raise ValueError("Invalid observation time")
    normalized={"dependencies":{k:sorted(set(v)) for k,v in sorted(dependencies.items())},"critical":sorted(set(critical)),"management":sorted(set(management))}
    if groups:
        normalized["redundant_dependencies"]={k:sorted([{"members":sorted(g["members"]),"minimum":g["minimum"]} for g in v],key=lambda g:(g["members"],g["minimum"])) for k,v in sorted(groups.items())}
    payload=json.dumps(normalized,sort_keys=True,separators=(",",":"))
    digest=hashlib.sha256(payload.encode()).hexdigest()
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS dependency_memory (seq INTEGER PRIMARY KEY,digest TEXT NOT NULL,payload TEXT NOT NULL,first_seen REAL NOT NULL,last_seen REAL NOT NULL)")
        old=db.execute("SELECT seq,digest,last_seen FROM dependency_memory ORDER BY seq DESC LIMIT 1").fetchone()
        if old and now<=old[2]:
            return False
        if old and old[1]==digest:
            db.execute("UPDATE dependency_memory SET last_seen=? WHERE seq=?",(now,old[0]))
            return False
        db.execute("INSERT INTO dependency_memory(digest,payload,first_seen,last_seen) VALUES (?,?,?,?)",(digest,payload,now,now))
        db.execute("DELETE FROM dependency_memory WHERE seq <= (SELECT MAX(seq)-100 FROM dependency_memory)")
    return True

def dependency_memory_history(database):
    """Historical enrollment is advisory only, including after current config removal."""
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='dependency_memory'").fetchone():
            return []
        rows=db.execute("SELECT digest,payload,first_seen,last_seen FROM dependency_memory ORDER BY seq DESC LIMIT 20").fetchall()
    return [{"digest":d,"enrollment":json.loads(p),"first_seen":f,"last_seen":l,"authority":"none"} for d,p,f,l in rows]

def dependency_memory_collect(database):
    return dependency_memory_record(database,json.loads(os.environ.get("INFRAOPS_DEPENDENCIES","{}")),json.loads(os.environ.get("INFRAOPS_CRITICAL_DEVICES","[]")),json.loads(os.environ.get("INFRAOPS_MANAGEMENT_DEVICES","[]")),groups=json.loads(os.environ.get("INFRAOPS_REDUNDANT_DEPENDENCIES","{}")))
