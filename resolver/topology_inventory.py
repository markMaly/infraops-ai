"""Bounded read-only inventory through the existing RouterOS executor.
Counts are observations, not proof of a physical topology edge.
"""
import sqlite3
import time
import re
from contextlib import closing
from .topology_memory import TopologyMemory
from .topology_changes import topology_track_snapshot
from .config_drift import config_drift_collect
from .digital_twin import dependency_memory_collect

INVENTORY_MENUS=("/ip/arp","/interface/bridge/host","/ip/neighbor","/interface/ethernet")

def topology_inventory(database,rpc,devices):
    if not isinstance(devices,list) or len(devices)>20 or any(not isinstance(d,str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",d) for d in devices):
        raise ValueError("Invalid enrolled device list")
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("CREATE TABLE IF NOT EXISTS topology_inventory (device TEXT,menu TEXT,count INTEGER,status TEXT,observed REAL,PRIMARY KEY(device,menu))")
    for device in dict.fromkeys(devices):
        for menu in INVENTORY_MENUS:
            count=None
            try:
                result=rpc({"_ui":"routeros_read","device":device,"path":menu,"mode":"count-only"})
                value=result.get("count")
                if result.get("exit_code")!=0 or result.get("timed_out") is not False or type(value) is not int or value<0:
                    raise ValueError("Unverified count")
                count=value
                status="ok"
            except Exception:
                status="unavailable"
            with closing(sqlite3.connect(database)) as db,db:
                db.execute("INSERT OR REPLACE INTO topology_inventory VALUES (?,?,?,?,?)",(device,menu,count,status,time.time()))

def topology_discover(database,rpc,devices):
    # All rows are evidence only. A neighbor or ARP entry does not prove a dependency.
    memory=TopologyMemory(database)
    for device in dict.fromkeys(devices):
        for kind in ("neighbors","arp","fdb"):
            try:
                result=rpc({"_ui":"routeros_topology_read","device":device,"kind":kind})
                if result.get("status")!="observed" or result.get("device")!=device or result.get("kind")!=kind:
                    continue
                rows=result.get("rows")
                if not isinstance(rows,list) or len(rows)>500:
                    continue
                stamp=time.time()
                topology_track_snapshot(database,device,kind,rows,now=stamp)
                if kind=="neighbors":
                    identity=result.get("identity")
                    if isinstance(identity,str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,128}",identity):
                        with closing(sqlite3.connect(database)) as db,db:
                            db.execute("CREATE TABLE IF NOT EXISTS topology_device_identities (alias TEXT PRIMARY KEY,identity TEXT NOT NULL,observed REAL NOT NULL)")
                            db.execute("CREATE TABLE IF NOT EXISTS topology_identity_epochs(alias TEXT PRIMARY KEY,identity TEXT NOT NULL,first_seen REAL NOT NULL,last_seen REAL NOT NULL)")
                            db.execute("INSERT INTO topology_identity_epochs VALUES (?,?,?,?) ON CONFLICT(alias) DO UPDATE SET identity=excluded.identity,first_seen=CASE WHEN identity=excluded.identity AND excluded.last_seen-last_seen<=1800 THEN first_seen ELSE excluded.first_seen END,last_seen=excluded.last_seen WHERE excluded.last_seen>last_seen",(device,identity,stamp,stamp))
                            db.execute("INSERT OR REPLACE INTO topology_device_identities VALUES (?,?,?)",(device,identity,stamp))
                for row in rows:
                    if kind=="neighbors":
                        protocols=set(row.get("discovered-by","").lower().split(","))
                        for protocol in protocols.intersection({"lldp","cdp"}):
                            memory.record(device,"neighbor",row["identity"],protocol,observed=stamp)
                    elif kind=="arp":
                        memory.record(row["address"],"ip_to_mac",row["mac-address"],"arp")
                    elif kind=="fdb":
                        memory.record(device+"/"+row["on-interface"],"mac_on_port",row["mac-address"],"fdb")
            except (ValueError,TypeError,KeyError,OSError):
                continue


def topology_inventory_worker():
    import os
    import json
    while True:
        try:
            if os.environ.get("INFRAOPS_TOPOLOGY_ENABLED")=="1":
                try:
                    dependency_memory_collect(DB)
                except (ValueError,TypeError,sqlite3.Error):
                    print('Dependency memory: invalid or unavailable enrollment',flush=True)
                devices=json.loads(os.environ.get("INFRAOPS_TOPOLOGY_DEVICES","[]"))
                topology_inventory(DB,device_rpc,devices)
                if os.environ.get('INFRAOPS_CONFIG_DRIFT_ENABLED')=='1':
                    config_drift_collect(DB,backup_status,devices)
                if os.environ.get("INFRAOPS_TOPOLOGY_DISCOVERY")=="1":
                    topology_discover(DB,device_rpc,devices)
        except Exception as exc:
            print("Topology inventory:",type(exc).__name__,flush=True)
        time.sleep(900)
