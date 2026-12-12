#!/usr/bin/env python3
"""Offline review of evidence claims, never a deployment authorization."""
import argparse
import hashlib
import json
from pathlib import Path
import re

GATES=tuple(f"PA{i:02d}" for i in range(1,15))
MAX_BYTES=16*1024*1024


def review(directory,candidate):
    if not re.fullmatch(r"[a-f0-9]{40}",candidate):
        raise ValueError("Full candidate SHA required")
    directory=Path(directory)
    result={"schema":1,"candidate":candidate,"decision":"NO_GO",
            "release_authorized":False,"provenance_verified":False,"gates":{}}
    for gate in GATES:
        path=directory/(gate+".json")
        try:
            if path.is_symlink() or not path.is_file():
                raise FileNotFoundError(gate)
            with path.open("rb") as stream:
                raw=stream.read(MAX_BYTES+1)
            if len(raw)>MAX_BYTES:
                raise ValueError("Oversized evidence")
            row=json.loads(raw)
            if not isinstance(row,dict) or row.get("candidate")!=candidate or row.get("gate")!=gate:
                raise ValueError("Evidence binding mismatch")
            status=row.get("status")
            if status not in ("PASS","FAIL","PARTIAL","BLOCKED"):
                raise ValueError("Unknown evidence status")
            result["gates"][gate]={"status":"UNVERIFIED_CLAIM",
                "claimed_status":status,"sha256":hashlib.sha256(raw).hexdigest()}
        except FileNotFoundError:
            result["gates"][gate]={"status":"MISSING"}
        except (OSError,ValueError,TypeError):
            result["gates"][gate]={"status":"INVALID"}
    result["claims_complete"]=all(row.get("claimed_status")=="PASS" for row in result["gates"].values())
    return result


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--evidence",type=Path,required=True)
    parser.add_argument("--candidate",required=True)
    args=parser.parse_args()
    print(json.dumps(review(args.evidence,args.candidate),indent=2))
    return 1


if __name__=="__main__":
    raise SystemExit(main())
