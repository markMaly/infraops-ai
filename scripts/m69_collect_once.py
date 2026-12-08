#!/usr/bin/env python3
"""One-shot read-only collector for a dedicated staging textfile exporter."""
import argparse
import json
import os
from pathlib import Path
import tempfile
import time
try:
    from . import m69_resource_monitor as resources, m69_queue_monitor as queues
except ImportError:
    import m69_resource_monitor as resources
    import m69_queue_monitor as queues


def atomic_publish(directory, content):
    directory=Path(directory)
    if not directory.is_absolute() or directory.resolve()!=directory or not directory.is_dir():
        raise ValueError("Invalid output directory")
    fd,name=tempfile.mkstemp(prefix=".m69-",dir=directory)
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as file:
            os.fchmod(file.fileno(),0o644)
            file.write(content)
            file.flush()
            os.fsync(file.fileno())
        os.replace(name,directory/"infraops-soak.prom")
        dfd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def validate(config):
    if set(config)!={"containers","databases","queue_database"}:
        raise ValueError("Invalid configuration fields")
    containers=config["containers"]
    databases=config["databases"]
    queue=config["queue_database"]
    if not isinstance(containers,list) or not 1<=len(containers)<=4 or any(not isinstance(n,str) or not resources.NAME.fullmatch(n) for n in containers) or len(set(containers))!=len(containers):
        raise ValueError("Invalid containers")
    if not isinstance(databases,list) or not 1<=len(databases)<=16 or any(not isinstance(p,str) or not Path(p).is_absolute() for p in databases) or len(set(databases))!=len(databases):
        raise ValueError("Invalid databases")
    if not isinstance(queue,str) or queue not in databases:
        raise ValueError("Queue database must be explicitly selected")


def collect_once(config, output):
    try:
        validate(config)
        report=resources.collect(config["containers"],config["databases"])
        ok,metrics=queues.collect(config["queue_database"])
        # Empty or partial inventory must never satisfy all() vacuously.
        if set(report["containers"])!=set(config["containers"]) or set(report["databases"])!={str(i) for i in range(len(config["databases"]))}:
            raise ValueError("Incomplete resource inventory")
        resources_ok=all(type(row["up"]) is int and row["up"]==1 for group in ("containers","databases") for row in report[group].values())
        # Queue collection failure must not leave stale resource lines looking healthy.
        if ok is not True:
            healthy=False
            content=metrics+"infraops_soak_collector_queue_partial 1\n"
        else:
            healthy=resources_ok is True
            content=resources.prometheus(report)+metrics+"infraops_soak_collector_queue_partial 0\n"
    except Exception:
        healthy=False
        content="infraops_soak_queue_up 0\ninfraops_soak_collector_queue_partial 1\n"
    content+=f"infraops_soak_collector_success {int(healthy)}\ninfraops_soak_collector_completed_timestamp_seconds {time.time()}\n"
    atomic_publish(output,content)
    return healthy


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args()
    with args.config.open("rb") as file:
        raw=file.read(65537)
    if len(raw)>65536:
        raise ValueError("Oversized configuration")
    return 0 if collect_once(json.loads(raw),args.output) else 1


if __name__=="__main__":
    raise SystemExit(main())
