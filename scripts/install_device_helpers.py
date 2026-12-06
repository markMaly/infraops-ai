#!/usr/bin/env python3
"""Install fixed device helpers from a verified SSH-signed Git commit.
Run on the enrolled Linux host. Never grants sudo access or activates writes.
Policies and fencing ledgers are not overwritten. Interrupted updates require
operator reconciliation before another installation.
"""
import argparse
import hashlib
import json
import os
import re
import stat
import subprocess
import tempfile
import fcntl
from pathlib import Path

FILES={"scripts/device_write_helper.py":"infraops-device-write",
       "scripts/qnap_plex_recovery.py":"infraops-plex-recovery",
       "scripts/qnap_storage_health.py":"infraops-qnap-storage-health"}

def digest(raw):
    return hashlib.sha256(raw).hexdigest()

def trusted(path,kind=None):
    if not path.is_absolute() or path.resolve()!=path:
        raise ValueError("Untrusted path")
    for p in (path,*path.parents):
        s=p.lstat()
        if s.st_uid!=0 or s.st_mode&0o022 or stat.S_ISLNK(s.st_mode):
            raise ValueError("Untrusted owner or permissions")
        if p!=path and not stat.S_ISDIR(s.st_mode):
            raise ValueError("Untrusted parent")
    info=path.lstat()
    if kind=="file" and (not stat.S_ISREG(info.st_mode) or info.st_nlink!=1):
        raise ValueError("Expected private regular file")
    if kind=="dir" and not stat.S_ISDIR(info.st_mode):
        raise ValueError("Expected directory")
    return path

def git(repo,*args):
    return subprocess.run(["/usr/bin/git","-C",str(repo),*args],check=True,capture_output=True,timeout=60).stdout

def candidates(repo,commit,signers,profile,git_run=git):
    if not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",commit):
        raise ValueError("Use exact commit SHA")
    git_run(repo,"-c","gpg.format=ssh","-c","gpg.ssh.allowedSignersFile="+str(signers),"-c","gpg.minTrustLevel=fully","verify-commit",commit)
    chosen=FILES if profile=="qnap" else {next(iter(FILES)):FILES[next(iter(FILES))]} if profile=="linux" else None
    if chosen is None:
        raise ValueError("Invalid host profile")
    result={}
    for source,name in chosen.items():
        raw=git_run(repo,"show",commit+":"+source)
        if not raw or len(raw)>262144:
            raise ValueError("Invalid helper size")
        compile(raw,source,"exec")
        result[name]=raw
    return result

def syncdir(path):
    fd=os.open(path,os.O_RDONLY|os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)

def atomic(path,data,mode):
    fd,tmp=tempfile.mkstemp(prefix=".infraops-",dir=path.parent)
    try:
        with os.fdopen(fd,"wb") as stream:
            stream.write(data)
            stream.flush()
            os.fchmod(stream.fileno(),mode)
            os.fsync(stream.fileno())
        os.replace(tmp,path)
        syncdir(path.parent)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

def install(destination,state_dir,commit,files,*,validate=trusted):
    validate(destination,"dir")
    validate(state_dir,"dir")
    marker=state_dir/"helpers.pending"
    state=state_dir/"helpers.json"
    if marker.exists() or marker.is_symlink():
        raise ValueError("Interrupted helper installation")
    previous={}
    if state.exists() or state.is_symlink():
        validate(state,"file")
        previous=json.loads(state.read_text())["hashes"]
    for name in files:
        if name not in FILES.values():
            raise ValueError("Unknown helper")
        path=destination/name
        if path.exists() or path.is_symlink():
            validate(path,"file")
            if previous.get(name)!=digest(path.read_bytes()):
                raise ValueError("Unmanaged helper or source drift")
        elif name in previous:
            raise ValueError("Previously installed helper missing")
    if set(previous)-set(files):
        raise ValueError("Cannot implicitly remove helpers")
    hashes={name:digest(raw) for name,raw in files.items()}
    if previous==hashes and state.exists() and json.loads(state.read_text()).get("commit")==commit:
        return "unchanged"
    atomic(marker,json.dumps({"commit":commit,"hashes":hashes}).encode(),0o600)
    for name,raw in files.items():
        atomic(destination/name,raw,0o755)
        if digest((destination/name).read_bytes())!=hashes[name]:
            raise RuntimeError("Installed helper mismatch")
    atomic(state,json.dumps({"commit":commit,"hashes":hashes}).encode(),0o600)
    marker.unlink()
    syncdir(state_dir)
    return "installed"

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--repo",type=Path,required=True)
    p.add_argument("--signers",type=Path,required=True)
    revision=p.add_mutually_exclusive_group(required=True)
    revision.add_argument("--commit")
    revision.add_argument("--follow-signed-main",action="store_true")
    p.add_argument("--profile",choices=("linux","qnap"),required=True)
    a=p.parse_args()
    if os.geteuid()!=0:
        p.error("Root required")
    trusted(a.repo,"dir")
    trusted(a.repo/".git","dir")
    trusted(a.repo/".git/config","file")
    trusted(a.signers,"file")
    trusted(Path(__file__).absolute(),"file")
    dest=trusted(Path("/usr/local/sbin"),"dir")
    root=Path("/var/lib/infraops-device")
    root.mkdir(mode=0o700,exist_ok=True)
    trusted(root,"dir")
    if root.stat().st_mode&0o077:
        raise ValueError("Private state directory required")
    fd=os.open(root/"install.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        if a.follow_signed_main:
            git(a.repo,"fetch","--no-tags","origin","+refs/heads/main:refs/remotes/origin/main")
            a.commit=git(a.repo,"rev-parse","--verify","refs/remotes/origin/main^{commit}").decode("ascii").strip()
        files=candidates(a.repo,a.commit,a.signers,a.profile)
        state=root/"helpers.json"
        if state.exists() or state.is_symlink():
            trusted(state,"file")
            prior=json.loads(state.read_text())["commit"]
            if not re.fullmatch(r"[a-f0-9]{40}|[a-f0-9]{64}",prior):
                raise ValueError("Invalid previous revision")
            git(a.repo,"merge-base","--is-ancestor",prior,a.commit)
        write_fd=os.open(root/"writes.sqlite.lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            fcntl.flock(write_fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            print(install(dest,root,a.commit,files))
        finally:
            os.close(write_fd)
    finally:
        os.close(fd)

if __name__=="__main__":
    main()
