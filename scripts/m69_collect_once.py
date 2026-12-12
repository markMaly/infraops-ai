#!/usr/bin/env python3
"""One-shot read-only collector for a dedicated staging textfile exporter."""
import argparse
import json
import math
import os
from pathlib import Path
import tempfile
import time
try:
    from . import m69_resource_monitor as resources, m69_queue_monitor as queues
except ImportError:
    import m69_resource_monitor as resources
    import m69_queue_monitor as queues

CONFIG_MAX_BYTES = 65536


def atomic_publish(directory, content):
    directory=Path(directory)
    if not directory.is_absolute() or directory.resolve()!=directory or not directory.is_dir():
        raise ValueError("Invalid output directory")
    fd,name=tempfile.mkstemp(prefix=".m69-",dir=directory)
    try:
        with os.fdopen(fd,"w",encoding="utf-8") as file:
            if hasattr(os, "fchmod"):
                os.fchmod(file.fileno(),0o644)
            file.write(content)
            file.flush()
            os.fsync(file.fileno())
        os.replace(name,directory/"infraops-soak.prom")
        if hasattr(os, "O_DIRECTORY"):
            dfd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
    finally:
        if os.path.exists(name):
            os.unlink(name)


def failure_snapshot(reason):
    """Minimal fail-closed metrics that clear any prior healthy resource lines."""
    return (
        "infraops_soak_queue_up 0\n"
        "infraops_soak_collector_queue_partial 1\n"
        f"infraops_soak_collector_success 0\n"
        f"infraops_soak_collector_completed_timestamp_seconds {time.time()}\n"
        f"infraops_soak_collector_config_error 1\n"
        f"# reason {reason}\n"
    )


def validate(config):
    allowed = {"containers", "databases", "queue_database", "host_monitoring"}
    if not isinstance(config, dict) or not {"containers", "databases", "queue_database"} <= set(config) or set(config) - allowed:
        raise ValueError("Invalid configuration fields")
    containers=config["containers"]
    databases=config["databases"]
    queue=config["queue_database"]
    if not isinstance(containers,list) or not 1<=len(containers)<=4 or any(not isinstance(n,str) or not resources.NAME.fullmatch(n) for n in containers) or len(set(containers))!=len(containers):
        raise ValueError("Invalid containers")
    def absolute_db(path):
        # Production collectors run on Linux; accept POSIX-absolute strings even when
        # evaluated on a Windows developer host where Path('/tmp/x').is_absolute() is false.
        return isinstance(path,str) and (path.startswith("/") or Path(path).is_absolute())
    if not isinstance(databases,list) or not 1<=len(databases)<=16 or any(not absolute_db(p) for p in databases) or len(set(databases))!=len(databases):
        raise ValueError("Invalid databases")
    if not isinstance(queue,str) or queue not in databases:
        raise ValueError("Queue database must be explicitly selected")
    if "host_monitoring" in config and config["host_monitoring"] is not True and config["host_monitoring"] is not False:
        raise ValueError("Invalid host_monitoring flag")


def _exact_availability(value, name):
    if type(value) is not int or value not in (0, 1):
        raise ValueError(f"Invalid {name} availability flag")
    return value


def collect_once(config, output):
    try:
        validate(config)
        report=resources.collect(config["containers"],config["databases"])
        ok,metrics=queues.collect(config["queue_database"])
        # Empty or partial inventory must never satisfy all() vacuously.
        if set(report["containers"])!=set(config["containers"]) or set(report["databases"])!={str(i) for i in range(len(config["databases"]))}:
            raise ValueError("Incomplete resource inventory")
        resources_ok=all(type(row["up"]) is int and row["up"]==1 for group in ("containers","databases") for row in report[group].values())
        host=report.get("host") if isinstance(report.get("host"), dict) else None
        require_host = config.get("host_monitoring") is True
        host_ok = True
        host_metrics = ""
        if require_host:
            if host is None:
                raise ValueError("Missing required host evidence group")
            host_ok = _exact_availability(host.get("up"), "host") == 1
        elif host is not None:
            host_ok = _exact_availability(host.get("up"), "host") == 1
        if host is not None:
            # Optional pressure/process groups expose their own availability bits.
            for key in ("memory_pressure_up", "oom_counter_up", "cpu_counters_up", "process_counters_up", "file_handles_up"):
                if key in host:
                    _exact_availability(host[key], key)
            observed = host.get("observed")
            if observed is not None:
                if type(observed) not in (int, float) or not math.isfinite(observed) or observed < 0:
                    raise ValueError("Invalid host observation timestamp")
                if observed > time.time() + 5:
                    raise ValueError("Future host observation")
                if time.time() - observed > 300:
                    raise ValueError("Stale host observation")
        # Queue collection failure must not leave stale resource lines looking healthy.
        if ok is not True:
            healthy=False
            content=metrics+"infraops_soak_collector_queue_partial 1\n"
        else:
            healthy=resources_ok is True and host_ok is True
            content=resources.prometheus(report)+metrics+"infraops_soak_collector_queue_partial 0\n"+host_metrics
    except Exception:
        healthy=False
        content="infraops_soak_queue_up 0\ninfraops_soak_collector_queue_partial 1\n"
    content+=f"infraops_soak_collector_success {int(healthy)}\ninfraops_soak_collector_completed_timestamp_seconds {time.time()}\n"
    atomic_publish(output,content)
    return healthy


def load_config(path):
    path = Path(path)
    if not path.is_absolute():
        raise ValueError("Configuration path must be absolute")
    with path.open("rb") as file:
        raw = file.read(CONFIG_MAX_BYTES + 1)
    if len(raw) > CONFIG_MAX_BYTES:
        raise ValueError("Oversized configuration")
    config = json.loads(raw.decode("utf-8"))
    if not isinstance(config, dict):
        raise ValueError("Invalid configuration type")
    validate(config)
    return config


def protected_collect(config_path, output_path):
    """Protected entrypoint: configuration failures publish a failure snapshot when possible."""
    output = Path(output_path)
    try:
        config = load_config(config_path)
    except Exception as exc:
        reason = type(exc).__name__
        try:
            atomic_publish(output, failure_snapshot(reason))
        except Exception:
            return 2
        return 1
    try:
        return 0 if collect_once(config, output) else 1
    except Exception:
        try:
            atomic_publish(output, failure_snapshot("CollectorException"))
        except Exception:
            return 2
        return 1


def main(argv=None):
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config",type=Path,required=True)
    parser.add_argument("--output",type=Path,required=True)
    args=parser.parse_args(argv)
    return protected_collect(args.config, args.output)


if __name__=="__main__":
    raise SystemExit(main())
