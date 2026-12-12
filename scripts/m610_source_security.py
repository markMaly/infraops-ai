#!/usr/bin/env python3
"""Limited heuristic scan of tracked source. No secret values in reports."""
import argparse
import json
from pathlib import Path
import re
import subprocess

PATTERNS={
    "private_key": re.compile(rb"-----BEGIN (?:RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----"),
    "github_token": re.compile(rb"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b"),
    "aws_access_key": re.compile(rb"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    "openai_key": re.compile(rb"\bsk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{32,}\b"),
}
MAX_FILE=4*1024*1024
MAX_FILES=20000


def scan(path, data):
    findings=[]
    for category,pattern in PATTERNS.items():
        for match in pattern.finditer(data):
            findings.append({"path":path,"line":data.count(b"\n",0,match.start())+1,"category":category})
            if len(findings)>=100:
                return findings
    return findings


def git(repo,*args):
    return subprocess.run(["/usr/bin/git","-C",str(repo),*args],check=True,
        stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=30).stdout


def review(repo, run=git):
    findings=[]
    incomplete=[]
    warnings=[]
    try:
        raw=run(repo,"ls-tree","-rlz","HEAD")
        records=raw.split(b"\0")
        if len(records)>MAX_FILES+1:
            raise ValueError("Too many files")
        for record in records:
            if not record:
                continue
            meta,name=record.split(b"\t",1)
            mode,kind,oid,size=meta.split()
            path=name.decode("utf-8")
            if kind!=b"blob" or mode not in (b"100644",b"100755"):
                incomplete.append({"path":path,"reason":"non_regular_entry"})
                continue
            if int(size)>MAX_FILE:
                incomplete.append({"path":path,"reason":"size_limit"})
                continue
            data=run(repo,"cat-file","blob",oid.decode("ascii"))
            if len(data)!=int(size):
                raise ValueError("Blob size mismatch")
            findings.extend(scan(path,data))
            if path.startswith(".github/workflows/"):
                for line in data.splitlines():
                    m=re.match(rb"\s*(?:-\s*)?uses:\s*([^\s#]+)",line)
                    if m and not m[1].startswith((b"./",b"docker://")) and not re.search(rb"@[a-f0-9]{40}$",m[1]):
                        warnings.append({"path":path,"category":"action_not_sha_pinned"})
                if re.search(rb"(?m)^\s*pull_request_target\s*:",data):
                    findings.append({"path":path,"category":"pull_request_target_review_required"})
            if path.endswith(".service") and re.search(rb"(?m)^User=root\s*$",data):
                warnings.append({"path":path,"category":"root_service_review_required"})
    except (OSError,ValueError,subprocess.SubprocessError):
        incomplete.append({"reason":"scan_failed"})
    return {"status":"FAIL" if findings or incomplete else "PASS",
            "scope":"tracked_HEAD_heuristics_only","findings":findings,
            "incomplete":incomplete,"warnings":warnings,"release_authorized":False}


def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo",type=Path,required=True)
    args=parser.parse_args()
    result=review(args.repo)
    print(json.dumps(result,indent=2))
    return 0 if result["status"]=="PASS" else 1


if __name__=="__main__":
    raise SystemExit(main())
