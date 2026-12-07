#!/usr/bin/env python3
"""Diagnostic only; run reviewed trusted code on staging, never candidate install."""
import argparse
import json
import os
from pathlib import Path
import platform
import re
import shutil
import time
try:
    from . import deploy
except ImportError:
    import deploy

MIB=1024**2


def capacity():
    fields={}
    for line in Path("/proc/meminfo").read_text().splitlines():
        key,_,value=line.partition(":")
        if key in ("MemTotal","MemAvailable"):
            fields[key]=int(value.split()[0])*1024
    return {"architecture":platform.machine(),"cpu_count":os.cpu_count() or 0,
            "memory_total_bytes":fields["MemTotal"],
            "memory_available_bytes":fields["MemAvailable"]}


def readiness(repo, config_path, candidate, api=deploy, host=capacity):
    if not re.fullmatch(r"[a-f0-9]{40}",candidate):
        raise ValueError("Full candidate SHA required")
    result={"candidate":candidate,"observed":time.time(),"decision":"NO_GO",
            "release_authorized":False,"checks":{}}
    checks=result["checks"]
    def check(name,fn):
        try:
            value=fn()
            checks[name]={"status":"PASS"}
            return True,value
        except Exception as exc:
            checks[name]={"status":"FAIL","error_type":type(exc).__name__}
            return False,None
    def host_check():
        info=host()
        result["host"]=info
        if info["cpu_count"]<2 or info["memory_available_bytes"]<1024*MIB:
            raise ValueError("Insufficient baseline capacity")
    check("host_capacity",host_check)
    ok,config=check("deployment_config",lambda:api.load_config(config_path))
    dependent=("pending_marker","upgrade_plan","lifecycle_executables","target_identity",
               "database_integrity","executor_ledgers","backup_capacity_lower_bound")
    if not ok:
        for name in dependent:
            checks[name]={"status":"NOT_RUN"}
    else:
        check("pending_marker",lambda:api.require_no_pending(config))
        def plan_check():
            plan=api.make_plan(repo,config,candidate)
            if plan.get("commit")!=candidate:
                raise ValueError("Candidate mismatch")
            return plan
        check("upgrade_plan",plan_check)
        check("lifecycle_executables",lambda:api.preflight_lifecycle(config))
        check("target_identity",lambda:api.observe_quiescence(config,stopped=False))
        db_ok,databases=check("database_integrity",lambda:api.database_preflight(config))
        ledger_ok,ledgers=check("executor_ledgers",lambda:api.validate_executor_ledgers(config))
        if db_ok and ledger_ok:
            def disk_check():
                parent=Path(config["backup_root"])
                while not parent.exists():
                    parent=parent.parent
                required=max(2*1024*MIB,2*sum(row["estimated_bytes"] for row in databases+ledgers))
                free=shutil.disk_usage(parent).free
                result["backup_capacity"]={"free_bytes":free,"minimum_bytes":required}
                if free<required:
                    raise ValueError("Insufficient backup capacity")
            check("backup_capacity_lower_bound",disk_check)
        else:
            checks["backup_capacity_lower_bound"]={"status":"NOT_RUN"}
    for name in ("trusted_signature","actual_quiescence","candidate_install_space",
                 "verified_backup_restore","service_health","dns_grafana_cloudflare",
                 "port_conflicts","live_acceptance"):
        checks[name]={"status":"NOT_VERIFIED"}
    result["diagnostic_status"]="PASS" if all(row["status"] in ("PASS","NOT_VERIFIED") for row in checks.values()) else "FAIL"
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo",type=Path,required=True)
    parser.add_argument("--config",type=Path,required=True)
    parser.add_argument("--candidate",required=True)
    args=parser.parse_args()
    result=readiness(args.repo,args.config,args.candidate)
    print(json.dumps(result,indent=2))
    return 0 if result["diagnostic_status"]=="PASS" else 1


if __name__=="__main__":
    raise SystemExit(main())
