#!/usr/bin/env python3
"""Read-only source review. No deployment, network access, or release authorization."""
import argparse
import ast
import json
from pathlib import Path
import re
import subprocess

REQUIRED=(
    "scripts/deploy.py","scripts/auto_deploy.py",
    "scripts/m69_resource_monitor.py","scripts/m69_queue_monitor.py",
    "scripts/m69_collect_once.py","scripts/m69_stability_orchestrator.py",
    "scripts/m69_acceptance_review.py",
    "monitoring/grafana/m69-stability.json",
    "monitoring/prometheus/m69-stability.rules.yml",
    "monitoring/systemd/infraops-soak-collector.service",
    "monitoring/systemd/infraops-soak-collector.timer",
    ".github/workflows/resolver-tests.yml",".github/workflows/m69-stability.yml",
)
MAX_SOURCE=4*1024*1024


def git(repo,*args):
    return subprocess.run(["/usr/bin/git","-C",str(repo),*args],check=True,
        stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=20).stdout


def review(repo, candidate, run=git):
    if not re.fullmatch(r"[a-f0-9]{40}",candidate):
        raise ValueError("Full candidate commit SHA required")
    result={"candidate":candidate,"release_authorized":False,"decision":"NO_GO",
        "gates":{"signature":"NOT_VERIFIED","ci":"NOT_VERIFIED",
                 "live_acceptance":"NOT_VERIFIED","deployment":"NOT_VERIFIED"}}
    errors=[]
    try:
        actual=run(repo,"rev-parse","--verify",candidate+"^{commit}").decode().strip()
        if actual!=candidate:
            raise ValueError("Commit mismatch")
        if run(repo,"rev-parse","HEAD").decode().strip()!=candidate:
            errors.append("checkout_revision_mismatch")
        if run(repo,"status","--porcelain=v1","--untracked-files=all"):
            errors.append("dirty_checkout")
        tracked=run(repo,"ls-tree","-r","--name-only","-z",candidate).decode().split("\0")
        if any("__pycache__" in Path(p).parts or p.endswith((".pyc",".pyo")) for p in tracked):
            errors.append("tracked_bytecode")
        for path in REQUIRED:
            if path not in tracked:
                errors.append("missing:"+path)
                continue
            try:
                entry=run(repo,"ls-tree",candidate,"--",path).decode().split()
                if not entry or entry[0] not in ("100644","100755"):
                    raise ValueError("Not a regular Git file")
                data=run(repo,"show",candidate+":"+path)
                if not data or len(data)>MAX_SOURCE:
                    raise ValueError("Invalid source size")
                if path.endswith(".py"):
                    ast.parse(data.decode(),filename=path)
                elif path.endswith(".json"):
                    obj=json.loads(data)
                    if not isinstance(obj,dict):
                        raise ValueError("Invalid JSON object")
            except (ValueError,SyntaxError,UnicodeError,subprocess.SubprocessError,OSError):
                errors.append("invalid:"+path)
    except (ValueError,UnicodeError,subprocess.SubprocessError,OSError):
        errors.append("repository_unavailable_or_invalid")
    result["errors"]=sorted(set(errors))
    result["gates"]["source_preflight"]="FAIL" if errors else "PASS"
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo",type=Path,required=True)
    parser.add_argument("--candidate",required=True)
    args=parser.parse_args()
    result=review(args.repo,args.candidate)
    print(json.dumps(result,indent=2))
    return 0 if result["gates"]["source_preflight"]=="PASS" else 1


if __name__=="__main__":
    raise SystemExit(main())
