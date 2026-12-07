#!/usr/bin/env python3
"""Read-only deployment inventory. No enrollment or live write authorization."""
import argparse
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import time

CONTAINERS=("infraops-ai-agent","grafana","prometheus","loki","alloy","cloudflared","cadvisor")
UNITS=("docker.service","infraops-auto-deploy.service","infraops-auto-deploy.timer","infraops-independent-watchdog.service","infraops-sqlite-backup.timer","infraops-device-helpers.timer","infraops-executor.service")
ROOTS=(Path("/opt/infraops-executor"),Path("/var/lib/infraops-device"),Path("/var/lib/infraops-deploy"))

def command(argv):
    result=subprocess.run(argv,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=8,check=True)
    if len(result.stdout)>262144:
        raise ValueError("Inventory output too large")
    return result.stdout.decode("utf-8")

def inspect_container(name,run):
    # Explicit projections only; never inspect Config.Env, labels, or command arguments.
    fmt="{{.Id}}\n{{.State.Status}}\n{{.HostConfig.RestartPolicy.Name}}\n{{json .Mounts}}"
    try:
        ident,status,restart,mounts=run(["/usr/bin/docker","inspect","--type","container","--format",fmt,"--",name]).splitlines()
        if not re.fullmatch(r"[a-f0-9]{64}",ident):
            raise ValueError("Invalid container identity")
        rows=json.loads(mounts)
        if not isinstance(rows,list) or len(rows)>128:
            raise ValueError("Invalid mounts")
        return {"name":name,"id":ident,"status":status,"restart_policy":restart,"mounts":[{k:r[k] for k in ("Type","Source","Destination","RW") if k in r} for r in rows]}
    except Exception as exc:
        return {"name":name,"status":"unavailable","error_type":type(exc).__name__}

def inspect_unit(name,run):
    try:
        raw=run(["/usr/bin/systemctl","show","--property=LoadState,ActiveState,SubState,UnitFileState,MainPID","--",name])
        fields=dict(line.split("=",1) for line in raw.splitlines())
        keys=("LoadState","ActiveState","SubState","UnitFileState","MainPID")
        return {"name":name,**{k:fields[k] for k in keys if k in fields}}
    except Exception as exc:
        return {"name":name,"status":"unavailable","error_type":type(exc).__name__}

def candidate_files(root):
    # Do not follow symlinks or read file contents. Bounded directory traversal.
    items=[]
    pending=[(Path(root),0)]
    visited=0
    while pending and visited<2048:
        folder,depth=pending.pop()
        try:
            if folder.resolve()!=folder or not stat.S_ISDIR(folder.lstat().st_mode):
                continue
            with os.scandir(folder) as entries:
                for entry in entries:
                    visited+=1
                    if visited>2048:
                        break
                    try:
                        info=entry.stat(follow_symlinks=False)
                        if stat.S_ISDIR(info.st_mode) and depth<3:
                            if entry.name in ("audit","backups","data","operations","state"):
                                pending.append((Path(entry.path),depth+1))
                        elif stat.S_ISREG(info.st_mode) and Path(entry.name).suffix in (".db",".sqlite",".sqlite3",".jsonl",".json"):
                            items.append({"path":entry.path,"bytes":info.st_size,"uid":info.st_uid,"mode":oct(stat.S_IMODE(info.st_mode)),"links":info.st_nlink})
                    except OSError:
                        continue
        except OSError:
            continue
    return {"root":str(root),"files":items,"truncated":bool(pending or visited>=2048),"complete":False}

def collect(run=command):
    containers=[inspect_container(n,run) for n in CONTAINERS]
    roots=list(ROOTS)
    for c in containers:
        if c["name"]!="infraops-ai-agent":
            continue
        for m in c.get("mounts",[]):
            source=m.get("Source")
            if m.get("Destination")=="/data" and isinstance(source,str) and source.startswith("/") and source!="/":
                roots.append(Path(source))
    return {"schema":1,"observed":time.time(),"containers":containers,"units":[inspect_unit(n,run) for n in UNITS],"candidate_files":[candidate_files(r) for r in dict.fromkeys(roots)],"authority":"none","inventory_complete":False,"quiescence_verified":False}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    print(json.dumps(collect(),indent=2))

if __name__=="__main__":
    main()
