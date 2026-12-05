#!/usr/bin/env python3
"""Export closed incident episodes without deleting or changing live history."""
import argparse
from contextlib import closing
import hashlib
import json
import math
import os
from pathlib import Path
import sqlite3
import stat
import tempfile
import time


def export_archive(source, destination, before, limit=10000, timeout=60):
    source, destination = Path(source), Path(destination)
    if type(before) not in (int,float) or not math.isfinite(before) or not 0 < before <= time.time():
        raise ValueError("Invalid archive cutoff")
    if type(limit) is not int or not 1 <= limit <= 100000:
        raise ValueError("Invalid archive limit")
    if type(timeout) not in (int,float) or not 0 < timeout <= 3600:
        raise ValueError("Invalid archive timeout")
    if not stat.S_ISREG(source.lstat().st_mode):
        raise ValueError("Expected regular source database")
    folder=destination.parent
    info=folder.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid() or info.st_mode & 0o077:
        raise ValueError("Expected private archive directory")
    if destination.exists() or destination.is_symlink():
        raise FileExistsError(destination)
    deadline=time.monotonic()+timeout
    fd, name=tempfile.mkstemp(prefix=".archive-",dir=folder)
    temp=Path(name)
    digest=hashlib.sha256()
    count=0
    total_bytes=0
    try:
        with os.fdopen(fd,"wb") as out, closing(sqlite3.connect(source.absolute().as_uri()+"?mode=ro",uri=True,timeout=1)) as db:
            db.row_factory=sqlite3.Row
            db.set_progress_handler(lambda:int(time.monotonic()>=deadline),1000)
            db.execute("BEGIN")
            def write(value):
                nonlocal total_bytes
                if time.monotonic()>=deadline:
                    raise TimeoutError("Archive deadline exceeded")
                line=(json.dumps(value,ensure_ascii=False,allow_nan=False,separators=(",",":"))+"\n").encode()
                if len(line)>16*1024*1024:
                    raise ValueError("Archive record exceeds size limit")
                total_bytes+=len(line)
                if total_bytes>256*1024*1024:
                    raise ValueError("Archive byte limit exceeded")
                out.write(line)
                digest.update(line)
            write({"type":"header","schema":1,"before":before,"scope":"closed_episodes_and_outcomes"})
            rows=db.execute("SELECT * FROM resolver_episodes WHERE ended IS NOT NULL AND ended<? AND outcome IN ('resolved','escalated','superseded') ORDER BY ended,incident,generation LIMIT ?",(before,limit+1))
            for row in rows:
                if count>=limit:
                    raise ValueError("Archive limit exceeded; choose an earlier cutoff or larger limit")
                episode=dict(row)
                outcomes=[]
                outcome_bytes=0
                for item in db.execute("SELECT * FROM resolver_outcomes WHERE incident=? AND generation=? AND fingerprint=? ORDER BY created,outcome LIMIT 1001",(row["incident"],row["generation"],row["fingerprint"])):
                    if len(outcomes)>=1000:
                        raise ValueError("Episode outcome limit exceeded")
                    value=dict(item)
                    outcome_bytes+=len(json.dumps(value,ensure_ascii=False,allow_nan=False).encode())
                    if outcome_bytes>8*1024*1024:
                        raise ValueError("Episode outcomes exceed size limit")
                    outcomes.append(value)
                write({"type":"episode","episode":episode,"outcomes":outcomes})
                count+=1
            checksum=digest.hexdigest()
            out.write((json.dumps({"type":"footer","episodes":count,"sha256":checksum})+"\n").encode())
            out.flush()
            os.fsync(out.fileno())
        os.link(temp,destination)
        dfd=os.open(folder,os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
        return {"episodes":count,"sha256":checksum}
    finally:
        temp.unlink(missing_ok=True)


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source",type=Path)
    parser.add_argument("destination",type=Path)
    parser.add_argument("--before",type=float,required=True,help="Unix timestamp cutoff")
    parser.add_argument("--limit",type=int,default=10000)
    args=parser.parse_args()
    print(json.dumps(export_archive(args.source,args.destination,args.before,args.limit)))


if __name__=="__main__":
    main()
