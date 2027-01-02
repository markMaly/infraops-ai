"""Persist explicit topology observations, never infer authority from a link."""
import json
import os
import re
import sqlite3
import time
from contextlib import closing

def ensure_topology_observation_schema(database):
    """Keep neighbor observations separate from the legacy host-lookup table.

    Startup still creates topology_observations(ip, observed, evidence). The graph
    reader expects device/relation/peer/source. Rename the legacy table before
    creating the neighbor schema so /topology does not fail on a missing column.
    """
    with closing(sqlite3.connect(database)) as db, db:
        row = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='topology_observations'").fetchone()
        if row:
            cols = {item[1] for item in db.execute("PRAGMA table_info(topology_observations)")}
            if "device" not in cols:
                host = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='topology_host_observations'").fetchone()
                if host:
                    db.execute("INSERT OR IGNORE INTO topology_host_observations(ip, observed, evidence) SELECT ip, observed, evidence FROM topology_observations")
                    db.execute("DROP TABLE topology_observations")
                else:
                    db.execute("ALTER TABLE topology_observations RENAME TO topology_host_observations")
        db.execute("CREATE TABLE IF NOT EXISTS topology_observations (device TEXT,relation TEXT,peer TEXT,source TEXT,observed REAL,PRIMARY KEY(device,relation,peer,source))")
        db.execute("CREATE TABLE IF NOT EXISTS topology_host_observations (ip TEXT PRIMARY KEY, observed REAL NOT NULL, evidence TEXT NOT NULL)")


class TopologyMemory:
    SOURCES=frozenset(("lldp","cdp","fdb","arp","dns","inventory","enrollment"))
    RELATIONS=frozenset(("neighbor","mac_on_port","ip_to_mac","name_to_ip","enrolled","hosts_container","runs_service","provides_storage","depends_on_dns","uses_uplink","uses_tunnel","manages_device"))
    def __init__(self,database):
        self.database=database
        ensure_topology_observation_schema(database)
    def record(self,device,relation,peer,source,observed=None):
        if source not in self.SOURCES or relation not in self.RELATIONS:
            raise ValueError("Unsupported topology evidence")
        if not all(isinstance(v,str) and 0<len(v)<=256 for v in (device,peer)):
            raise ValueError("Invalid identity")
        stamp=time.time() if observed is None else float(observed)
        if not 0<stamp<=time.time()+5:
            raise ValueError("Invalid observation time")
        with closing(sqlite3.connect(self.database)) as db,db:
            db.execute("INSERT INTO topology_observations VALUES (?,?,?,?,?) ON CONFLICT(device,relation,peer,source) DO UPDATE SET observed=MAX(observed,excluded.observed)",(device,relation,peer,source,stamp))
    def recent(self,device,max_age=3600):
        with closing(sqlite3.connect(self.database)) as db:
            return [dict(zip(("device","relation","peer","source","observed"),row)) for row in db.execute("SELECT * FROM topology_observations WHERE device=? AND observed>=? ORDER BY observed DESC LIMIT 100",(device,time.time()-max_age))]

def enrolled_infrastructure_observations(database,now=None):
    """Project administrator enrollments into observational twin edges. Never physical proof."""
    now=time.time() if now is None else now
    memory=TopologyMemory(database)
    recorded=0
    def valid(name):
        return isinstance(name,str) and bool(re.fullmatch(r"[A-Za-z0-9_.:-]{1,128}",name))
    catalogs=(
        ("INFRAOPS_DOCKER_RECOVERY_ENROLLMENT","hosts_container","service"),
        ("INFRAOPS_SERVICE_RECOVERY_ENROLLMENT","runs_service","device"),
        ("INFRAOPS_NAS_HEALTH_ENROLLMENT","provides_storage","resource"),
        ("INFRAOPS_WAN_HEALTH_ENROLLMENT","uses_uplink","name"),
        ("INFRAOPS_CLOUDFLARE_ENROLLMENT","uses_tunnel","device"),
    )
    for env_name,relation,key in catalogs:
        try:
            entries=json.loads(os.environ.get(env_name,"[]"))
        except (ValueError,TypeError):
            continue
        if not isinstance(entries,list):
            continue
        for entry in entries[:30]:
            if not isinstance(entry,dict):
                continue
            host=entry.get("host") or entry.get("device") or entry.get("controller") or entry.get("instance")
            peer=entry.get(key) or entry.get("service") or entry.get("container") or entry.get("tunnel_id") or entry.get("name")
            if valid(host) and valid(str(peer)):
                try:
                    memory.record(host,relation,str(peer),"enrollment",now)
                    recorded+=1
                except ValueError:
                    continue
    return {"recorded":recorded,"physical_attachment_verified":False,"authority":"none"}
