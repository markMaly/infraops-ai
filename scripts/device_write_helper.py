#!/usr/bin/env python3
"""Root-owned host helper for explicitly enrolled fixed writes.
Durable at-most-once admission, not atomic CAS against external administrators.
Install only on isolated/accepted hosts; no automatic recovery of ambiguous writes.
"""
import argparse
import fcntl
import json
import os
import re
import sqlite3
import stat
import subprocess
from contextlib import closing
from pathlib import Path

def private(path,directory=False):
    p=Path(path)
    if not p.is_absolute() or p.resolve()!=p:
        raise ValueError("Untrusted path")
    for parent in p.parents:
        s=parent.lstat()
        if not stat.S_ISDIR(s.st_mode) or s.st_uid!=0 or s.st_mode&0o022:
            raise ValueError("Untrusted parent")
    s=p.lstat()
    if s.st_uid!=0 or s.st_mode&0o077 or not (stat.S_ISDIR(s.st_mode) if directory else stat.S_ISREG(s.st_mode) and s.st_nlink==1):
        raise ValueError("Untrusted file")
    return p

MAINTENANCE_HELPERS={"plex":"/usr/local/sbin/infraops-plex-recovery","certificate":"/usr/local/sbin/infraops-certificate-renewal","fibaro":"/usr/local/sbin/infraops-fibaro-recovery","wan":"/usr/local/sbin/infraops-wan-recovery"}

def run_fixed(argv):
    return subprocess.run(argv,capture_output=True,text=True,timeout=180 if argv[0]==MAINTENANCE_HELPERS["certificate"] else 30,check=True).stdout.strip()

def systemd_state(unit,run):
    raw=run(["/usr/bin/systemctl","show","--property=ActiveState,InvocationID","--",unit])
    pairs=[line.split("=",1) for line in raw.splitlines()]
    if len(pairs)!=2 or any(len(pair)!=2 for pair in pairs) or {pair[0] for pair in pairs}!={"ActiveState","InvocationID"}:
        raise ValueError("Ambiguous systemd identity response")
    fields=dict(pairs)
    return fields["ActiveState"]+":"+fields["InvocationID"]

def docker_state(ident,run):
    return run(["/usr/bin/docker","inspect","--type","container","--format","{{.Id}}:{{.State.Status}}","--",ident])

def execute(database,policy,kind,target,action,token,dispatch,expected,run=run_fixed,stop=lambda:False):
    if type(token) is not int or not 1<=token<2**63 or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
        raise ValueError("Invalid fence identity")
    if kind=="systemd":
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.@-]{0,79}\.service",target) or action not in ("start","restart") or not re.fullmatch(r"(?:active|failed|inactive):[a-f0-9]{32}",expected):
            raise ValueError("Invalid service request")
        if action=="start" and not expected.startswith(("failed:","inactive:")):
            return "blocked"
        read=lambda:systemd_state(target,run)
        command=["/usr/bin/systemctl",action,"--",target]
    elif kind=="docker":
        if action!="start" or not re.fullmatch(r"[a-f0-9]{64}",target) or expected!=target+":exited":
            raise ValueError("Invalid Docker request")
        read=lambda:docker_state(target,run)
        command=["/usr/bin/docker","start","--",target]
    elif kind in MAINTENANCE_HELPERS:
        if action!="apply" or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.:/-]{0,63}",target) or expected!="ready":
            raise ValueError("Invalid maintenance request")
        executable=MAINTENANCE_HELPERS[kind]
        read=lambda:run([executable,"status",target])
        command=[executable,"apply",target]
    else:
        return "unsupported"
    if not isinstance(policy,dict) or not isinstance(policy.get(kind),dict) or not isinstance(policy[kind].get(target),list) or action not in policy[kind][target]:
        return "blocked"
    # Serialize every cooperating host writer, including across resource types.
    lock=os.open(str(database)+".lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        with closing(sqlite3.connect(database)) as db:
            with db:
                db.execute("CREATE TABLE IF NOT EXISTS host_writes(dispatch TEXT PRIMARY KEY, target TEXT NOT NULL, token INTEGER NOT NULL, action TEXT NOT NULL, expected TEXT NOT NULL, status TEXT NOT NULL, UNIQUE(target,token))")
                db.execute("BEGIN IMMEDIATE")
                key=kind+":"+target
                prior=db.execute("SELECT target,token,action,expected,status FROM host_writes WHERE dispatch=?",(dispatch,)).fetchone()
                if prior:
                    return "duplicate" if prior[:4]==(key,token,action,expected) else "identity_conflict"
                # Unknown physical outcome quarantines the entire host, not only
                # its resource alias. A different subsystem can share dependencies.
                if db.execute("SELECT 1 FROM host_writes WHERE status IS NULL OR status NOT IN ('completed','blocked') LIMIT 1").fetchone():
                    return "blocked"
                if db.execute("SELECT 1 FROM host_writes WHERE target=? AND token>=? LIMIT 1",(key,token)).fetchone():
                    return "blocked"
                if stop() is not False or read()!=expected:
                    return "blocked"
                db.execute("INSERT INTO host_writes VALUES (?,?,?,?,?,'applying')",(dispatch,key,token,action,expected))
            # Claim survives a crash or a lost subprocess response. Never replay.
            if stop() is not False or read()!=expected:
                with db:
                    db.execute("UPDATE host_writes SET status='blocked' WHERE dispatch=?",(dispatch,))
                return "blocked"
            # A device read may block; check stop again after it completes.
            if stop() is not False:
                with db:
                    db.execute("UPDATE host_writes SET status='blocked' WHERE dispatch=? AND status='applying'",(dispatch,))
                return "blocked"
            output=run(command)
            if kind in MAINTENANCE_HELPERS and output!="applied":
                return "uncertain"
            # A successful CLI exit is not proof of the requested process state.
            # Leave the durable claim applying (quarantined) on ambiguous readback.
            if kind=="systemd":
                observed=read()
                if not re.fullmatch(r"active:[a-f0-9]{32}",observed) or observed.split(":")[1]==expected.split(":")[1]:
                    return "uncertain"
            elif kind=="docker" and read()!=target+":running":
                return "uncertain"
            with db:
                if db.execute("UPDATE host_writes SET status='completed' WHERE dispatch=? AND status='applying'",(dispatch,)).rowcount != 1:
                    return "uncertain"
            return "applied"
    except BlockingIOError:
        return "busy"
    finally:
        os.close(lock)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind",choices=("systemd","docker",*MAINTENANCE_HELPERS))
    parser.add_argument("target")
    parser.add_argument("action",choices=("start","restart","apply"))
    parser.add_argument("token",type=int)
    parser.add_argument("dispatch")
    parser.add_argument("expected")
    args=parser.parse_args()
    if os.geteuid()!=0:
        raise SystemExit("Root required")
    root=private("/var/lib/infraops-device",True)
    if (root/"helpers.pending").exists() or (root/"helpers.pending").is_symlink():
        raise SystemExit("Interrupted helper installation")
    policyfile=private("/etc/infraops/device-write-policy.json")
    with policyfile.open() as stream:
        raw=stream.read(32769)
    if len(raw)>32768:
        raise SystemExit("Policy too large")
    policy=json.loads(raw)
    database=root/"writes.sqlite"
    if not database.exists():
        try:
            os.close(os.open(database,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600))
        except FileExistsError:
            pass
    private(database)
    for suffix in (".lock","-journal","-wal","-shm"):
        p=Path(str(database)+suffix)
        if p.exists() or p.is_symlink():
            private(p)
    def stop():
        if (root/"helpers.pending").exists() or (root/"helpers.pending").is_symlink():
            return True
        p=Path("/etc/infraops/device-emergency-stop")
        try:
            p.lstat()
            return True
        except FileNotFoundError:
            return False
    result=execute(database,policy,args.kind,args.target,args.action,args.token,args.dispatch,args.expected,stop=stop)
    print(result)
    return 0 if result=="applied" else 1

if __name__=="__main__":
    raise SystemExit(main())
