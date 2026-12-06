"""Read existing scheduled backup metadata; never create a backup or restore it."""
import sqlite3
import time
import re
from contextlib import closing

def config_drift_observe(database,device,metadata,now=None):
    if metadata.get("device")!=device or not isinstance(metadata.get("latest"),list):
        return
    latest=metadata["latest"]
    if len(latest)<2 or not isinstance(latest[0],dict) or not isinstance(latest[1],dict):
        return
    current,previous=latest[:2]
    hashes=[item.get("sha256") for item in (current,previous)]
    if not all(isinstance(h,str) and re.fullmatch(r"[a-f0-9]{64}",h) for h in hashes):
        return
    names=[item.get("file") for item in (current,previous)]
    if not all(isinstance(n,str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,256}",n) for n in names) or names[0]==names[1]:
        return
    comparison=metadata.get("comparison")
    if not isinstance(comparison,dict) or type(comparison.get("changed")) is not bool:
        return
    counts=[comparison.get(k) for k in ("added_lines","removed_lines")]
    if not all(type(v) is int and 0<=v<=1000000 for v in counts):
        return
    stamp=time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("CREATE TABLE IF NOT EXISTS config_drift_events (device TEXT,current_file TEXT,previous_file TEXT,current_hash TEXT,previous_hash TEXT,changed INTEGER,added INTEGER,removed INTEGER,first_observed REAL,PRIMARY KEY(device,current_file,previous_file,current_hash,previous_hash))")
        db.execute("INSERT OR IGNORE INTO config_drift_events VALUES (?,?,?,?,?,?,?,?,?)",(device,*names,*hashes,int(comparison["changed"]),*counts,stamp))

def config_drift_classify(added,removed,field=None):
    """Classify backup/compliance deltas by security and operational impact. Advisory only."""
    if type(added) is not int or type(removed) is not int or added<0 or removed<0:
        raise ValueError("Invalid drift counts")
    field=field if isinstance(field,str) else ""
    security_fields=("telnet_enabled","ftp_enabled","http_enabled","api_plain_enabled","ssh_enabled","https_enabled","api_tls_enabled","firewall","acl","user","password","certificate")
    network_fields=("vlan","bridge","route","routing","dns","neighbor","lldp","address")
    security="elevated" if any(token in field.lower() for token in security_fields) or added+removed>=50 else "limited" if added or removed else "none"
    operational="elevated" if any(token in field.lower() for token in network_fields) or added+removed>=20 else "limited" if added or removed else "none"
    if security=="elevated" and operational=="elevated":
        impact="critical"
    elif security=="elevated" or operational=="elevated":
        impact="elevated"
    elif security=="limited" or operational=="limited":
        impact="limited"
    else:
        impact="none"
    return {"security_impact":security,"operational_impact":operational,"overall_impact":impact,"authority":"none"}

def config_drift_history(database,device=None,since=0,until=None):
    until=time.time() if until is None else until
    with closing(sqlite3.connect(database)) as db:
        db.row_factory=sqlite3.Row
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='config_drift_events'").fetchone():
            return []
        sql="SELECT device,added,removed,first_observed FROM config_drift_events WHERE changed=1 AND first_observed>=? AND first_observed<=?"
        args=[since,until]
        if device is not None:
            sql+=" AND device=?"
            args.append(device)
        rows=[dict(row) for row in db.execute(sql+" ORDER BY first_observed DESC LIMIT 100",args)]
    for row in rows:
        row.update(config_drift_classify(row["added"],row["removed"]))
    return rows

def config_drift_collect(database,reader,devices):
    for device in dict.fromkeys(devices):
        try:
            config_drift_observe(database,device,reader({"device":device}))
        except Exception as exc:
            print("Configuration drift read:",type(exc).__name__,flush=True)
