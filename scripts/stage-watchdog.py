#!/usr/bin/env python3
"""Stage a standalone watchdog bundle; never install or activate services."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
MODULES=("independent_watchdog.py","distributed_stop.py")
UNITS=("infraops-independent-watchdog.service","infraops-independent-watchdog.timer")

def stage_watchdog(destination):
    destination=Path(destination)
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    destination.mkdir(mode=0o700)
    try:
        package=destination/"resolver"
        package.mkdir(mode=0o700)
        (package/"__init__.py").write_text("",encoding="utf-8")
        for name in MODULES:
            source=ROOT/"resolver"/name
            content=source.read_bytes()
            compile(content,str(source),"exec")
            (package/name).write_bytes(content)
        for name in UNITS:
            (destination/name).write_bytes((ROOT/"deploy"/"systemd"/name).read_bytes())
        (destination/"watchdog.example.json").write_bytes((ROOT/"deploy"/"watchdog.example.json").read_bytes())
        # -I excludes PYTHONPATH and the working directory. Explicitly insert only the staged root.
        subprocess.run([sys.executable,"-I","-B","-c","import sys; sys.path.insert(0,sys.argv[1]); from resolver.independent_watchdog import watchdog_stopped; from resolver.distributed_stop import distributed_stop_active",str(destination.resolve())],check=True,timeout=10,cwd="/")
        hashes={str(p.relative_to(destination)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(destination.rglob("*")) if p.is_file()}
        (destination/"SHA256SUMS.json").write_text(json.dumps(hashes,indent=2)+"\n")
        for p in destination.rglob("*"):
            p.chmod(0o700 if p.is_dir() else 0o600)
        return hashes
    except Exception:
        shutil.rmtree(destination)
        raise

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("destination",type=Path)
    args=parser.parse_args()
    print(json.dumps(stage_watchdog(args.destination),indent=2))

if __name__=="__main__":
    main()
