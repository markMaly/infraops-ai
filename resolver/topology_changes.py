"""Persist positive changes and conservative disappearance evidence per collector."""
import json
import sqlite3
import time
from contextlib import closing

def topology_track_snapshot(database,device,kind,rows,now=None):
    if kind not in ("neighbors","arp","fdb") or not isinstance(rows,list) or len(rows)>500:
        raise ValueError("Invalid snapshot")
    stamp=time.time() if now is None else now
    entries={}
    for row in rows:
        if kind=="neighbors":
            key=(row["mac-address"].upper(),row["interface"])
            value={"identity":row["identity"],"interface":row["interface"],"protocols":row.get("discovered-by","")}
        elif kind=="arp":
            key=(row["address"],row.get("interface",""))
            value={"mac":row["mac-address"].upper()}
        else:
            key=(row["mac-address"].upper(),row.get("bridge",""),row["on-interface"])
            value={"port":row["on-interface"]}
        if not all(isinstance(v,str) and len(v)<=128 for v in key) or not all(isinstance(v,str) and len(v)<=128 for v in value.values()):
            raise ValueError("Invalid topology identity")
        k=json.dumps(key,separators=(",",":"))
        v=json.dumps(value,sort_keys=True,separators=(",",":"))
        if k in entries and entries[k]!=v:
            raise ValueError("Conflicting snapshot")
        entries[k]=v
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("CREATE TABLE IF NOT EXISTS topology_snapshot_entries (device TEXT,kind TEXT,identity TEXT,value TEXT,last_seen REAL,PRIMARY KEY(device,kind,identity))")
        db.execute("CREATE TABLE IF NOT EXISTS topology_snapshot_state (device TEXT,kind TEXT,last_success REAL,PRIMARY KEY(device,kind))")
        db.execute("CREATE TABLE IF NOT EXISTS topology_change_events (seq INTEGER PRIMARY KEY,device TEXT,kind TEXT,identity TEXT,change_type TEXT,before_value TEXT,after_value TEXT,observed REAL)")
        db.execute("BEGIN IMMEDIATE")
        state=db.execute("SELECT last_success FROM topology_snapshot_state WHERE device=? AND kind=?",(device,kind)).fetchone()
        if state and stamp<=state[0]:
            return
        old=dict(db.execute("SELECT identity,value FROM topology_snapshot_entries WHERE device=? AND kind=?",(device,kind)))
        for key,value in entries.items():
            previous=old.get(key)
            change="new_observation" if previous is None else "mapping_changed" if previous!=value else None
            if state and change:
                db.execute("INSERT INTO topology_change_events(device,kind,identity,change_type,before_value,after_value,observed) VALUES (?,?,?,?,?,?,?)",(device,kind,key,change,previous,value,stamp))
            db.execute("INSERT OR REPLACE INTO topology_snapshot_entries VALUES (?,?,?,?,?)",(device,kind,key,value,stamp))
        # Terse parsing can omit entries and FDB/ARP naturally age out. Never assert
        # disappearance or a physical port move from absence in a projected snapshot.
        db.execute("INSERT OR REPLACE INTO topology_snapshot_state VALUES (?,?,?)",(device,kind,stamp))

def topology_change_history(database):
    with closing(sqlite3.connect(database)) as db:
        db.row_factory=sqlite3.Row
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='topology_change_events'").fetchone():
            return []
        return [dict(row) for row in db.execute("SELECT * FROM topology_change_events ORDER BY seq DESC LIMIT 100")]


def topology_attachment_candidates(database,now=None,max_age=1800):
    """Correlate fresh FDB and ARP observations without inferring physical ports.
    Multiple observed ports may be uplinks; never elect one without evidence.
    """
    now=time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='topology_snapshot_entries'").fetchone():
            return []
        rows=db.execute("""SELECT e.device,e.kind,e.identity,e.value,e.last_seen,s.last_success
            FROM topology_snapshot_entries e JOIN topology_snapshot_state s
            ON s.device=e.device AND s.kind=e.kind
            WHERE e.kind IN ('arp','fdb') AND e.last_seen=s.last_success
            AND e.last_seen BETWEEN ? AND ? ORDER BY e.last_seen DESC LIMIT 2001""",(now-max_age,now)).fetchall()
    if len(rows)>2000:
        return []
    candidates={}
    for device,kind,raw_key,raw_value,stamp,_ in rows:
        try:
            key=json.loads(raw_key)
            value=json.loads(raw_value)
            mac=(value["mac"] if kind=="arp" else key[0]).upper()
            import re
            if not re.fullmatch(r"[0-9A-F]{2}(?::[0-9A-F]{2}){5}",mac):
                continue
            entry=candidates.setdefault(mac,{"mac":mac,"addresses":set(),"ports":set(),"last_seen":0})
            if kind=="arp":
                import ipaddress
                entry["addresses"].add(str(ipaddress.ip_address(key[0])))
            else:
                entry["ports"].add((device,value["port"]))
            entry["last_seen"]=max(entry["last_seen"],stamp)
        except (ValueError,TypeError,KeyError,IndexError,AttributeError):
            continue
    return [{"mac":v["mac"],"addresses":sorted(v["addresses"]),"ports":[{"device":d,"port":p} for d,p in sorted(v["ports"])],"last_seen":v["last_seen"],"confidence":"multiple_observed_ports" if len(v["ports"])>1 else "single_observed_port" if v["ports"] else "address_only","physical_attachment_verified":False,"authority":"none"} for _,v in sorted(candidates.items()) if v["addresses"] or v["ports"]]


def topology_port_evidence(database,candidates,now=None,max_age=1800,identity_map=None,epoch_resolver=None):
    """Classify observed FDB ports using positive neighbor evidence only.
    A non-uplink candidate is not proof of a physical endpoint.
    """
    now=time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE name='topology_snapshot_state' AND type='table'").fetchone():
            return []
        rows=db.execute("""SELECT e.device,e.value,e.last_seen FROM topology_snapshot_entries e
            JOIN topology_snapshot_state s ON e.device=s.device AND e.kind=s.kind
            WHERE e.kind='neighbors' AND e.last_seen=s.last_success
            AND e.last_seen BETWEEN ? AND ? LIMIT 2001""",(now-max_age,now)).fetchall()
        snapshots=db.execute("SELECT device,last_success FROM topology_snapshot_state WHERE kind='neighbors' AND last_success BETWEEN ? AND ?",(now-max_age,now)).fetchall()
    if len(rows)>2000:
        return []
    import math
    switches={device for device,_ in snapshots}
    fresh=dict(snapshots)
    neighbors={}
    for device,raw,stamp in rows:
        try:
            v=json.loads(raw)
            protocols=set(v.get("protocols","").lower().split(","))
            if not protocols.intersection({"lldp","cdp"}):
                continue
            peer,port=v["identity"],v["interface"]
            if epoch_resolver is not None or identity_map is not None:
                peer=epoch_resolver(device,peer,stamp) if epoch_resolver is not None else identity_map.get(peer)
                if peer is None:
                    neighbors.setdefault((device,port),set()).add("unresolved:"+v["identity"])
                    continue
            if peer in switches and peer!=device and isinstance(port,str) and port:
                neighbors.setdefault((device,port),set()).add(peer)
        except (ValueError,TypeError,KeyError,AttributeError):
            continue
    output=[]
    for c in candidates:
        ports=[]
        for p in c["ports"]:
            device,port=p["device"],p["port"]
            peers=neighbors.get((device,port),set())
            # Positive reciprocal observations identify a likely switch link,
            # not a verified physical wire or a safe management path.
            reciprocal=sorted(peer for peer in peers if any(d==peer and device in targets for (d,_),targets in neighbors.items()))
            status="observed_switch_uplink" if reciprocal else "possible_switch_uplink" if peers else "no_switch_neighbor_observed" if device in fresh else "neighbor_evidence_unavailable"
            ports.append({**p,"role":status,"switch_neighbors":sorted(peers),"reciprocal_neighbors":reciprocal})
        remaining=[p for p in ports if p["role"]=="no_switch_neighbor_observed"]
        # Never elect a port when another port has unknown or one-sided evidence.
        candidate=remaining[0] if len(remaining)==1 and all(p["role"] in ("observed_switch_uplink","no_switch_neighbor_observed") for p in ports) else None
        output.append({"mac":c["mac"],"addresses":c["addresses"],"ports":ports,"likely_attachment":candidate,"physical_attachment_verified":False,"authority":"none"})
    return output
