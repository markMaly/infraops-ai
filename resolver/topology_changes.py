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
            value={"identity":row["identity"],"interface":row["interface"]}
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
