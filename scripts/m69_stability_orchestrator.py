#!/usr/bin/env python3
"""Read-only staging resource soak. PASS is resource evidence, not release authorization."""
import argparse
import json
import math
import os
from pathlib import Path
import time
try:
    from . import m69_resource_monitor as monitor
except ImportError:
    import m69_resource_monitor as monitor

MIB = 1024**2
LIMITS = {"memory_bytes":128*MIB,"main_rss_bytes":128*MIB,
          "main_fds":32,"main_threads":16,"tasks":32}
DB_GROWTH = 1024*MIB
MIN_FREE = 2*1024*MIB


def evaluate(samples, containers, databases, duration, interval):
    failures=set()
    expected={"containers":set(containers),"databases":{str(i) for i in range(len(databases))}}
    baseline={}
    previous=None
    for sample in samples:
        stamp=sample["elapsed"]
        if type(stamp) not in (int,float) or not math.isfinite(stamp) or stamp<0 or (previous is not None and
                (stamp<=previous or stamp-previous>interval*2)):
            failures.add("sample_gap_or_clock")
        previous=stamp
        for group,names in expected.items():
            rows=sample["resources"][group]
            if set(rows)!=names:
                failures.add(group+":inventory_changed")
            for name in names:
                row=rows.get(name,{})
                prefix=group+":"+name
                if type(row.get("up")) is not int or row["up"]!=1:
                    failures.add(prefix+":unavailable")
                    continue
                required=set(LIMITS)|{"restart_count","memory_limit_bytes"} if group=="containers" else {"bytes","wal_bytes","disk_free_bytes"}
                if any(type(row.get(k)) not in (int,float) or not math.isfinite(row[k]) or row[k]<0 for k in required):
                    failures.add(prefix+":invalid_metrics")
                    continue
                base=baseline.setdefault(prefix,row)
                if group=="containers":
                    if row["restart_count"]!=base["restart_count"]:
                        failures.add(prefix+":restart_changed")
                    if row["memory_limit_bytes"]<=0 or row["memory_bytes"]>=0.9*row["memory_limit_bytes"]:
                        failures.add(prefix+":memory_pressure")
                    for key,limit in LIMITS.items():
                        if row[key]-base[key]>limit:
                            failures.add(prefix+":"+key+"_growth")
                else:
                    if row["disk_free_bytes"]<MIN_FREE:
                        failures.add(prefix+":disk_low")
                    if row["bytes"]+row["wal_bytes"]-base["bytes"]-base["wal_bytes"]>DB_GROWTH:
                        failures.add(prefix+":database_growth")
    complete=(len(samples)>=2 and samples[0]["elapsed"]<=interval and
              samples[-1]["elapsed"]-samples[0]["elapsed"]>=duration and len(samples)>=math.ceil(duration/(2*interval))+1)
    return {"status":"FAIL" if failures else ("PASS" if complete else "INCOMPLETE"),
            "scope":"resource_only","samples":len(samples),"complete":complete,
            "elapsed_seconds":samples[-1]["elapsed"] if samples else 0,
            "failures":sorted(failures),"release_authorized":False}


def run(args, collect=monitor.collect, clock=time.monotonic, sleep=time.sleep):
    # Exclusive directory: never overwrite prior evidence or silently resume across reboot.
    args.output.mkdir(mode=0o700,parents=False,exist_ok=False)
    samples=[]
    started=clock()
    with (args.output/"samples.jsonl").open("x",encoding="utf-8") as log:
        try:
            while True:
                resources=collect(args.container,args.database)
                sample={"elapsed":clock()-started,"resources":resources}
                samples.append(sample)
                log.write(json.dumps(sample,allow_nan=False)+"\n")
                log.flush()
                os.fsync(log.fileno())
                observed_span=sample["elapsed"]-samples[0]["elapsed"]
                if observed_span>=args.duration:
                    break
                sleep(min(args.interval,max(0,args.duration-observed_span)))
        finally:
            report=evaluate(samples,args.container,args.database,args.duration,args.interval)
            with (args.output/"report.json").open("x",encoding="utf-8") as file:
                json.dump(report,file,indent=2,allow_nan=False)
    return report


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--container",action="append",default=[])
    parser.add_argument("--database",action="append",default=[])
    parser.add_argument("--output",type=Path,required=True)
    parser.add_argument("--duration",type=int,default=259200)
    parser.add_argument("--interval",type=int,default=60)
    args=parser.parse_args()
    if not 10<=args.interval<=300 or not args.interval<=args.duration<=259200:
        parser.error("Invalid duration or interval")
    if not args.container and not args.database:
        parser.error("Select resources explicitly")
    if len(args.container)>32 or len(args.database)>32 or len(set(args.container))!=len(args.container) or len(set(args.database))!=len(args.database):
        parser.error("Invalid resource selection")
    if any(not monitor.NAME.fullmatch(n) for n in args.container) or any(not Path(p).is_absolute() for p in args.database):
        parser.error("Invalid resource names or paths")
    result=run(args)
    print(json.dumps(result))
    return 0 if result["status"]=="PASS" else 1


if __name__=="__main__":
    raise SystemExit(main())
