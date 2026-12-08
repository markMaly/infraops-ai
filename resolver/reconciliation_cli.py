"""Local offline reconciliation CLI. Never starts or stops services itself.

Supports single-target quarantine release and forward-sequence operator
disposition. There is intentionally no unrestricted force-unlock action.
"""
import argparse
import json
import os
import re
import stat
import subprocess
import sys
import fcntl
from pathlib import Path
from .transaction_recovery import (
    production_reconciliation_inventory,
    operator_close_transaction,
    operator_release_quarantine,
    operator_release_forward_quarantine,
)
from .dns_operator_release import operator_release_dns_quarantine

CONFIG="/etc/infraops/reconciliation.json"
STOP=Path("/run/infraops-executor/emergency-stop")
ALLOW=Path("/run/infraops-executor/distributed-allow")
LOCK=Path("/run/infraops-executor/reconciliation.lock")

def load_enrollment(path=CONFIG):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd) as f:
        info=os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o077:
            raise ValueError("Private root configuration required")
        c=json.loads(f.read(8193))
    if not isinstance(c,dict) or set(c)!={"executor_base","agent_database","units"}:
        raise ValueError("Invalid reconciliation enrollment")
    for k in ("executor_base","agent_database"):
        p=Path(c[k])
        if not p.is_absolute() or p.resolve()!=p:
            raise ValueError("Canonical database paths required")
    units=c["units"]
    if not isinstance(units,dict) or set(units)!={"agent","executor","watchdog","watchdog_timer","authority"}:
        raise ValueError("Complete writer inventory required")
    if len(set(units.values()))!=5 or not all(isinstance(v,str) and re.fullmatch(r"[A-Za-z0-9_.@-]{1,128}\.(?:service|timer)",v) for v in units.values()):
        raise ValueError("Invalid unit identity")
    if not units["watchdog_timer"].endswith(".timer") or any(not v.endswith(".service") for k,v in units.items() if k!="watchdog_timer"):
        raise ValueError("Incorrect unit types")
    return c

def local_stop_confirmed():
    try:
        info=STOP.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o077:
            return False
        try:
            ALLOW.lstat()
            return False
        except FileNotFoundError:
            return True
    except OSError:
        return False

def cgroup_tree_empty(root=Path("/sys/fs/cgroup"),unit=None,control_group=""):
    """Inspect cgroup v2 recursively via the kernel's populated bit.
    Search the full hierarchy for the enrolled unit even when systemd has
    cleared its ControlGroup property after stopping it.
    """
    try:
        if not (root/"cgroup.controllers").is_file() or not unit or "/" in unit:
            return False
        if control_group and (not control_group.startswith("/") or ".." in Path(control_group).parts or Path(control_group).name!=unit):
            return False
        seen=0
        matches=set()
        def fail(exc):
            raise exc
        for directory,children,files in os.walk(root,followlinks=False,onerror=fail):
            seen+=1
            if seen>20000 or any((Path(directory)/child).is_symlink() for child in children):
                return False
            if Path(directory).name==unit:
                matches.add(Path(directory))
        if control_group:
            expected=root/control_group.lstrip("/")
            if expected.exists():
                matches.add(expected)
        for group in matches:
            raw=(group/"cgroup.events").read_text()
            pairs=[line.split() for line in raw.splitlines()]
            if any(len(pair)!=2 for pair in pairs):
                return False
            values=dict(pairs)
            if len(values)!=len(pairs) or values.get("populated")!="0":
                return False
        return True
    except (OSError,ValueError,TypeError):
        return False

def units_quiescent(units,runner=subprocess.run,cgroup_check=cgroup_tree_empty):
    """Require persistent masks, loaded unit identity, inactive state and empty PID slots.
    Operator must separately establish that all remote commands have finished.
    """
    try:
        for unit in units.values():
            r=runner(["/usr/bin/systemctl","show","--no-pager","--property=Id,LoadState,ActiveState,SubState,UnitFileState,MainPID,ControlPID,Job,ControlGroup","--",unit],capture_output=True,text=True,timeout=5,check=True)
            pairs=[line.split("=",1) for line in r.stdout.splitlines() if "=" in line]
            v=dict(pairs)
            if len(v)!=len(pairs) or v.get("Id")!=unit or v.get("LoadState")!="masked" or v.get("UnitFileState")!="masked" or v.get("ActiveState")!="inactive" or v.get("SubState")!="dead" or v.get("Job") not in ("","0"):
                return False
            if unit.endswith(".service"):
                if v.get("MainPID")!="0" or v.get("ControlPID")!="0" or "ControlGroup" not in v:
                    return False
                if cgroup_check(unit=unit,control_group=v["ControlGroup"]) is not True:
                    return False
        return True
    except Exception:
        return False

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action",choices=("inventory","close","release","release-forward","release-dns"))
    parser.add_argument("--kind",choices=("service","docker","access","maintenance"))
    parser.add_argument("--dispatch")
    parser.add_argument("--state")
    parser.add_argument("--updated",type=float)
    parser.add_argument("--target")
    parser.add_argument("--sequence")
    parser.add_argument("--role",choices=("dns1","dns2"))
    parser.add_argument("--reason",choices=("verified_consistent_unauthenticated","operator_verified_healthy"))
    parser.add_argument("--claims",help="JSON array of {dispatch,target,kind} for release-forward")
    parser.add_argument("--evidence")
    parser.add_argument("--remote-quiescence-reviewed",action="store_true")
    args=parser.parse_args()
    if os.geteuid()!=0 or not sys.stdin.isatty():
        raise ValueError("Root interactive terminal required")
    c=load_enrollment()
    if args.action=="inventory":
        print(json.dumps(production_reconciliation_inventory(c["executor_base"],c["agent_database"]),indent=2))
        return 0
    if args.action=="release-forward":
        if not all((args.sequence,args.claims,args.evidence,args.remote_quiescence_reviewed)):
            parser.error("sequence, claims, evidence and remote quiescence review required")
        try:
            claims=json.loads(args.claims)
        except json.JSONDecodeError as exc:
            raise ValueError("Invalid claims JSON") from exc
        operator=os.getlogin()
        if input("Type RELEASE-FORWARD "+args.sequence+": ")!="RELEASE-FORWARD "+args.sequence:
            return 1
        fd=os.open(LOCK,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o077:
                raise ValueError("Untrusted reconciliation lock")
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            result=operator_release_forward_quarantine(c["executor_base"],c["agent_database"],args.sequence,claims,operator,args.evidence,lambda:units_quiescent(c["units"]),local_stop_confirmed)
            print(result)
            return 0 if result=="operator_released" else 1
        finally:
            os.close(fd)
    if args.action=="release-dns":
        if not all((args.role,args.dispatch,args.evidence,args.reason,args.remote_quiescence_reviewed)):
            parser.error("role, dispatch, evidence, reason and remote quiescence review required")
        operator=os.getlogin()
        if input("Type RELEASE-DNS "+args.dispatch+": ")!="RELEASE-DNS "+args.dispatch:
            return 1
        fd=os.open(LOCK,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o077:
                raise ValueError("Untrusted reconciliation lock")
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            # CLI release is lab-scoped offline reconciliation. Production
            # authenticated live verification remains a separate acceptance gate.
            result=operator_release_dns_quarantine(
                c["agent_database"],args.role,args.dispatch,operator,args.evidence,args.reason,
                lambda:units_quiescent(c["units"]),local_stop_confirmed,mode="lab",
            )
            print(result)
            return 0 if result=="operator_released" else 1
        finally:
            os.close(fd)
    if not all((args.kind,args.dispatch,args.evidence,args.remote_quiescence_reviewed)):
        parser.error("kind, dispatch, evidence and remote quiescence review required")
    if args.action=="close" and (args.state is None or args.updated is None):
        parser.error("state and updated required")
    if args.action=="release" and not args.target:
        parser.error("target required")
    operator=os.getlogin()
    if input("Type "+args.action.upper()+" "+args.dispatch+": ")!=args.action.upper()+" "+args.dispatch:
        return 1
    fd=os.open(LOCK,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        st=os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o077:
            raise ValueError("Untrusted reconciliation lock")
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        idle=lambda:units_quiescent(c["units"])
        if args.action=="close":
            result=operator_close_transaction(c["executor_base"],args.kind,args.dispatch,args.state,args.updated,operator,args.evidence,idle,local_stop_confirmed)
        else:
            result=operator_release_quarantine(c["executor_base"],c["agent_database"],args.kind,args.dispatch,args.target,operator,args.evidence,idle,local_stop_confirmed)
        print(result)
        return 0 if result in ("operator_closed","operator_released") else 1
    finally:
        os.close(fd)

if __name__=="__main__":
    try:
        raise SystemExit(main())
    except (ValueError,OSError,RuntimeError) as exc:
        print("Reconciliation blocked:",type(exc).__name__,file=sys.stderr)
        raise SystemExit(1)
