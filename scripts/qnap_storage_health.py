#!/usr/bin/env python3
"""Read-only QuTS hero health projection for an explicitly enrolled inventory.
Unknown commands, incomplete observations and unsupported firmware fail closed.
No disk tests, repair, pool imports or storage writes are issued.
"""
import json
import re
import subprocess
import time
import os
import stat
from pathlib import Path

def collect(policy,run,now=time.time):
    if not isinstance(policy,dict) or set(policy)!={"zpool","smartctl","pools","disks"}:
        raise ValueError("Invalid storage policy")
    pools,disks=policy["pools"],policy["disks"]
    if not isinstance(pools,list) or not 1<=len(pools)<=32 or not all(isinstance(p,str) and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}",p) for p in pools) or len(set(pools))!=len(pools):
        raise ValueError("Invalid pool inventory")
    if not isinstance(disks,dict) or not 1<=len(disks)<=32 or not all(isinstance(k,str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}",k) and isinstance(v,str) and re.fullmatch(r"/dev/(?:sd[a-z]+|nvme[0-9]+n[0-9]+)",v) for k,v in disks.items()) or len(set(disks.values()))!=len(disks):
        raise ValueError("Invalid disk inventory")
    stamp=now()
    raw=run([policy["zpool"],"list","-H","-p","-o","name,health,capacity"])
    observed={}
    for line in raw.splitlines():
        p,health,capacity=line.split()
        if p in observed or not re.fullmatch(r"[0-9]{1,3}%?",capacity):
            raise ValueError("Ambiguous pool observation")
        used=int(capacity.rstrip("%"))
        observed[p]="healthy" if health=="ONLINE" and 0<=used<85 else "warning"
    if set(observed)!=set(pools):
        raise ValueError("Pool inventory changed")
    result={}
    for name,path in disks.items():
        data=json.loads(run([policy["smartctl"],"-j","-H","-i",path]))
        serial=data.get("serial_number")
        status=data.get("smart_status",{})
        result[name]="healthy" if serial==name and isinstance(status,dict) and status.get("passed") is True else "warning"
    if not 0<=now()-stamp<=30:
        raise ValueError("Storage sample expired during collection")
    return {"sample_time":stamp,"pools":observed,"disks":result}

def trusted(path,executable=False):
    p=Path(path)
    if not p.is_absolute() or p.resolve()!=p:
        raise ValueError("Untrusted path")
    for parent in p.parents:
        s=parent.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022:
            raise ValueError("Untrusted parent")
    s=p.lstat()
    if not stat.S_ISREG(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022 or s.st_nlink!=1 or (executable and not s.st_mode&0o100):
        raise ValueError("Untrusted file")
    return str(p)

def run(argv):
    result=subprocess.run(argv,capture_output=True,text=True,timeout=5,check=True)
    if len(result.stdout)>65536:
        raise ValueError("Oversized observation")
    return result.stdout.strip()

def main():
    if os.geteuid()!=0:
        return 1
    try:
        with open(trusted("/etc/infraops/qnap-storage-policy.json")) as stream:
            raw=stream.read(32769)
        if len(raw)>32768:
            return 1
        policy=json.loads(raw)
        for key in ("zpool","smartctl"):
            policy[key]=trusted(policy[key],True)
        print(json.dumps(collect(policy,run),allow_nan=False))
        return 0
    except Exception:
        return 1

if __name__=="__main__":
    raise SystemExit(main())
