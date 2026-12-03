"""Bounded read-only inventory through the existing RouterOS executor.
Counts are observations, not proof of a physical topology edge.
"""
import sqlite3
import time
import re
from contextlib import closing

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

def topology_inventory_worker():
    import os
    import json
    while True:
        try:
            if os.environ.get("INFRAOPS_TOPOLOGY_ENABLED")=="1":
                topology_inventory(DB,device_rpc,json.loads(os.environ.get("INFRAOPS_TOPOLOGY_DEVICES","[]")))
        except Exception as exc:
            print("Topology inventory:",type(exc).__name__,flush=True)
        time.sleep(900)
