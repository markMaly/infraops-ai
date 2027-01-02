"""Bounded evidence graph. Physical adjacency is not a directed dependency."""
import sqlite3
import time
from contextlib import closing
from .topology_changes import topology_change_history,topology_attachment_candidates,topology_port_evidence
from .config_drift import config_drift_history
from .topology_memory import ensure_topology_observation_schema

def topology_identity_map(database,now,max_age=1800):
    """Only unique fresh self identities map to enrolled aliases; no name guessing."""
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='topology_device_identities' AND type='table'").fetchone():
            return {}
        rows=db.execute("SELECT alias,identity,observed FROM topology_device_identities").fetchall()
    groups={}
    aliases={a for a,_,_ in rows}
    for alias,identity,stamp in rows:
        groups.setdefault(identity,[]).append((alias,stamp))
    return {identity:items[0][0] for identity,items in groups.items() if len(items)==1 and now-max_age<=items[0][1]<=now and (identity not in aliases or identity==items[0][0])}

def topology_epoch_resolver(database,now,max_age=1800):
    """Resolve only observations inside both current, continuous identity epochs."""
    import math
    identities=topology_identity_map(database,now,max_age)
    with closing(sqlite3.connect(database)) as db:
        exists=db.execute("SELECT 1 FROM sqlite_master WHERE name='topology_identity_epochs' AND type='table'").fetchone()
        rows=db.execute("SELECT alias,identity,first_seen,last_seen FROM topology_identity_epochs").fetchall() if exists else []
    epochs={a:(i,start,end) for a,i,start,end in rows if all(type(t) in (int,float) and math.isfinite(t) for t in (start,end)) and 0<start<=end<=now and now-end<=max_age}
    def resolve(device,peer,stamp):
        alias=identities.get(peer)
        source=epochs.get(device)
        dest=epochs.get(alias)
        if not source or not dest or dest[0]!=peer or identities.get(source[0])!=device:
            return None
        if not max(source[1],dest[1])<=stamp<=min(source[2],dest[2]):
            return None
        return alias
    return resolve

def build_topology_graph(rows,now,max_age=3600,identity_map=None,epoch_resolver=None):
    links={}
    nodes=set()
    for device,relation,peer,source,observed in rows:
        if relation=="neighbor" and epoch_resolver is not None:
            peer=epoch_resolver(device,peer,observed) or "unresolved:"+peer
        elif relation=="neighbor" and identity_map is not None:
            # Unresolved names must not collide with an enrolled alias.
            peer=identity_map.get(peer,"unresolved:"+peer)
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
    ensure_topology_observation_schema(database)
    with closing(sqlite3.connect(database)) as db:
        exists=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='topology_observations'").fetchone()
        rows=db.execute("SELECT device,relation,peer,source,observed FROM topology_observations WHERE observed>=? ORDER BY observed DESC LIMIT 2001",(now-3600,)).fetchall() if exists else []
    identities=topology_identity_map(database,now)
    resolve=topology_epoch_resolver(database,now)
    result=build_topology_graph(rows[:2000],now,epoch_resolver=resolve)
    result["identity_mapping"]=identities
    result["truncated"]=len(rows)>2000
    result["attachment_candidates"]=topology_attachment_candidates(database,now)
    result["attachment_evidence"]=topology_port_evidence(database,result["attachment_candidates"],now,epoch_resolver=resolve)
    result["changes"]=topology_change_history(database)
    result["configuration_changes"]=config_drift_history(database)
    return result

def topology_graph_at(database, at, max_age=3600):
    """Reconstitute a bounded twin slice from observations at a historical timestamp.

    Inferred links remain observational. Physical confirmation is never backfilled.
    """
    import math
    if type(at) not in (int,float) or not math.isfinite(at) or at<0:
        raise ValueError("Invalid topology timestamp")
    if type(max_age) not in (int,float) or not 60<=max_age<=86400:
        raise ValueError("Invalid topology max age")
    ensure_topology_observation_schema(database)
    with closing(sqlite3.connect(database)) as db:
        exists=db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='topology_observations'").fetchone()
        rows=db.execute("""SELECT device,relation,peer,source,observed FROM topology_observations
            WHERE observed>=? AND observed<=? ORDER BY observed DESC LIMIT 2001""",(at-max_age,at)).fetchall() if exists else []
    result=build_topology_graph(rows[:2000],at,max_age=max_age)
    result["as_of"]=at
    result["historical"]=True
    result["truncated"]=len(rows)>2000
    result["physical_attachment_verified"]=False
    result["changes"]=[row for row in topology_change_history(database) if type(row.get("observed")) in (int,float) and at-max_age<=row["observed"]<=at][:100]
    result["authority"]="none"
    return result
