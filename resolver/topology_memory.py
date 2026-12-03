"""Persist explicit topology observations, never infer authority from a link."""
import sqlite3
import time
from contextlib import closing

class TopologyMemory:
    SOURCES=frozenset(("lldp","cdp","fdb","arp","dns","inventory"))
    def __init__(self,database):
        self.database=database
        with closing(sqlite3.connect(database)) as db,db:
            db.execute("CREATE TABLE IF NOT EXISTS topology_observations (device TEXT,relation TEXT,peer TEXT,source TEXT,observed REAL,PRIMARY KEY(device,relation,peer,source))")
    def record(self,device,relation,peer,source,observed=None):
        if source not in self.SOURCES or relation not in ("neighbor","mac_on_port","ip_to_mac","name_to_ip","enrolled"):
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
