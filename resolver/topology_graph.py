"""Bounded evidence graph. Physical adjacency is not a directed dependency."""
import sqlite3
import time
from contextlib import closing
from .topology_changes import topology_change_history,topology_attachment_candidates,topology_port_evidence
from .config_drift import config_drift_history

def build_topology_graph(rows,now,max_age=3600):
    links={}
    nodes=set()
    for device,relation,peer,source,observed in rows:
        if not now-max_age<=observed<=now+5 or device==peer:
            continue
        if relation=="neighbor" and source in ("lldp","cdp"):
            a,b=sorted((device,peer))
            key=("neighbor",a,b)
        elif relation=="ip_to_mac" and source=="arp":
            key=(relation,device,peer.upper())
        elif relation=="mac_on_port" and source=="fdb":
            key=(relation,device,peer.upper())
        else:
            continue
        entry=links.setdefault(key,{"kind":key[0],"source":key[1],"target":key[2],"protocols":set(),"directions":set(),"last_seen":0})
        entry["protocols"].add(source)
        entry["directions"].add((device,peer))
        entry["last_seen"]=max(entry["last_seen"],observed)
        nodes.update(key[1:])
    edges=[]
    for key,entry in sorted(links.items()):
        directions=entry.pop("directions")
        entry["protocols"]=sorted(entry["protocols"])
        entry["confidence"]="reciprocal" if key[0]=="neighbor" and len(directions)>1 else "single_sided" if key[0]=="neighbor" else "observed_mapping"
        edges.append(entry)
    return {"nodes":sorted(nodes),"edges":edges,"generated_at":now,"max_age_seconds":max_age,"dependency_inference":False}

def topology_graph_snapshot(database):
    now=time.time()
    with closing(sqlite3.connect(database)) as db:
        exists=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='topology_observations'").fetchone()
        rows=db.execute("SELECT device,relation,peer,source,observed FROM topology_observations WHERE observed>=? ORDER BY observed DESC LIMIT 2001",(now-3600,)).fetchall() if exists else []
    result=build_topology_graph(rows[:2000],now)
    result["truncated"]=len(rows)>2000
    result["attachment_candidates"]=topology_attachment_candidates(database,now)
    result["attachment_evidence"]=topology_port_evidence(database,result["attachment_candidates"],now)
    result["changes"]=topology_change_history(database)
    result["configuration_changes"]=config_drift_history(database)
    return result
