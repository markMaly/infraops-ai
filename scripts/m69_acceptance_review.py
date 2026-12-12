#!/usr/bin/env python3
"""Offline evidence review only; never grants deployment or verifies provenance."""
import argparse
import hashlib
import json
from pathlib import Path
import re
try:
    from . import m69_stability_orchestrator as soak
    from . import m69_collect_once as collector
except ImportError:
    import m69_stability_orchestrator as soak
    import m69_collect_once as collector

DURATION=72*3600
INTERVAL=60
MAX_BYTES=64*1024*1024
MAX_SAMPLES=5000


def review(directory, config, candidate):
    collector.validate(config)
    if not re.fullmatch(r"[a-f0-9]{40}",candidate):
        raise ValueError("Full candidate SHA required")
    result={"candidate_claim":candidate,"release_authorized":False,
            "decision":"NO_GO","provenance_verified":False,
            "gates":{"ci":"NOT_VERIFIED","worker_liveness":"NOT_VERIFIED",
                     "queue_continuity":"NOT_VERIFIED","grafana_prometheus":"NOT_VERIFIED",
                     "physical_acceptance":"NOT_VERIFIED"}}
    try:
        path=Path(directory)/"samples.jsonl"
        with path.open("rb") as f:
            raw=f.read(MAX_BYTES+1)
        if len(raw)>MAX_BYTES or not raw.endswith(b"\n"):
            raise ValueError("Incomplete or oversized evidence")
        rows=raw.splitlines()
        if not 2<=len(rows)<=MAX_SAMPLES:
            raise ValueError("Invalid sample count")
        samples=[json.loads(line) for line in rows]
        for row in samples:
            if type(row["elapsed"]) not in (int,float):
                raise ValueError("Invalid elapsed value")
        computed=soak.evaluate(samples,config["containers"],config["databases"],DURATION,INTERVAL)
        result["resource_review"]=computed
        result["samples_sha256"]=hashlib.sha256(raw).hexdigest()
        result["gates"]["resource_soak"]=computed["status"]
    except (OSError,ValueError,TypeError,KeyError,AttributeError,OverflowError):
        result["gates"]["resource_soak"]="INVALID_OR_MISSING"
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence",type=Path,required=True)
    parser.add_argument("--config",type=Path,required=True)
    parser.add_argument("--candidate",required=True)
    args=parser.parse_args()
    with args.config.open("rb") as f:
        raw=f.read(65537)
    if len(raw)>65536:
        parser.error("Configuration too large")
    result=review(args.evidence,json.loads(raw),args.candidate)
    print(json.dumps(result,indent=2,allow_nan=False))
    return 1


if __name__=="__main__":
    raise SystemExit(main())
