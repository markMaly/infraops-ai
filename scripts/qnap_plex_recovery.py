#!/usr/bin/env python3
"""Opt-in QNAP Plex start helper. No storage mutation or NAS restart.
The operator must validate the exact QPKG script and install a trusted storage
health helper for the enrolled QuTS hero firmware before enabling writes.
"""
import argparse
import json
import os
import re
import stat
import subprocess
import time
from pathlib import Path

def trusted_file(path,executable=False):
    p=Path(path)
    if not p.is_absolute() or p.resolve()!=p:
        raise ValueError("Untrusted path")
    for parent in p.parents:
        s=parent.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022:
            raise ValueError("Untrusted parent")
    s=p.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022 or s.st_nlink!=1:
        raise ValueError("Untrusted file")
    if executable and not s.st_mode&0o100:
        raise ValueError("Not executable")
    return str(p)

def run(argv):
    return subprocess.run(argv,capture_output=True,text=True,timeout=25,check=True).stdout.strip()

def recovery(policy,action,resource,runner=run,now=time.time,stop=lambda:False):
    if action not in ("status","apply") or resource!="plex":
        raise ValueError("Invalid QNAP recovery request")
    if not isinstance(policy,dict) or set(policy)!={"package_script","storage_probe","pools","disks"}:
        return "blocked"
    for key in ("pools","disks"):
        values=policy[key]
        if not isinstance(values,list) or not 1<=len(values)<=32 or not all(isinstance(v,str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}",v) for v in values) or len(set(values))!=len(values):
            return "blocked"
    # No path or command is supplied by the incident or AI.
    package=policy["package_script"]
    if not isinstance(package,str) or not re.fullmatch(r"/share/[A-Za-z0-9_.-]+/\.qpkg/PlexMediaServer/[A-Za-z0-9_.-]+\.sh",package) or policy["storage_probe"]!="/usr/local/sbin/infraops-qnap-storage-health":
        return "blocked"
    def storage_ok():
        raw=runner([policy["storage_probe"]])
        if len(raw)>32768:
            return False
        data=json.loads(raw)
        if not isinstance(data,dict) or set(data)!={"sample_time","pools","disks"}:
            return False
        stamp=data["sample_time"]
        if type(stamp) not in (int,float) or not 0<=now()-stamp<=30:
            return False
        for key in ("pools","disks"):
            if not isinstance(data[key],dict) or set(data[key])!=set(policy[key]) or any(value!="healthy" for value in data[key].values()):
                return False
        return True
    if stop() is not False or not storage_ok():
        return "blocked"
    state=runner([package,"status"])
    if state=="running":
        return "healthy" if action=="status" else "blocked"
    if state!="stopped":
        return "blocked"
    if action=="status":
        return "ready"
    if stop() is not False or not storage_ok() or runner([package,"status"])!="stopped" or stop() is not False:
        return "blocked"
    runner([package,"start"])
    return "applied" if runner([package,"status"])=="running" else "uncertain"

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("status","apply"))
    parser.add_argument("resource",choices=("plex",))
    args=parser.parse_args()
    if os.geteuid()!=0:
        raise SystemExit("Root required")
    p=trusted_file("/etc/infraops/qnap-plex-policy.json")
    with open(p) as stream:
        raw=stream.read(32769)
    if len(raw)>32768:
        raise SystemExit("Policy too large")
    policy=json.loads(raw)
    trusted_file(policy["package_script"],True)
    trusted_file(policy["storage_probe"],True)
    def stop():
        try:
            Path("/etc/infraops/device-emergency-stop").lstat()
            return True
        except FileNotFoundError:
            return False
    result=recovery(policy,args.action,args.resource,stop=stop)
    print(result)
    return 0 if result in ("ready","healthy","blocked","applied") else 1

if __name__=="__main__":
    raise SystemExit(main())
