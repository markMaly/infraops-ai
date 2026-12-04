"""Opt-in QNAP Plex start helper. No stop, restart, package enable or storage writes."""
import hashlib
import json
import os
import stat
import subprocess
import sys
import time
import fcntl
import socket
import http.client
import re
import xml.etree.ElementTree as ET
from pathlib import Path

CONFIG="/etc/infraops/plex-recovery.json"
STOP="/run/infraops-executor/emergency-stop"
LOCKFILE="/run/infraops-plex-recovery.lock"
ENV={"PATH":"/sbin:/bin:/usr/sbin:/usr/bin","HOME":"/root"}

def trusted_file(path,private=False):
    p=Path(path)
    if not p.is_absolute() or p.resolve()!=p:
        raise ValueError("Noncanonical path")
    for parent in (p,*p.parents):
        st=parent.lstat()
        if st.st_uid!=0 or st.st_mode&0o022:
            raise ValueError("Untrusted path")
    st=p.lstat()
    if not stat.S_ISREG(st.st_mode) or (private and st.st_mode&0o077):
        raise ValueError("Untrusted file")
    return p

def plex_config(path=CONFIG):
    p=trusted_file(path,True)
    with p.open() as f:
        data=json.loads(f.read(4097))
    if not isinstance(data,dict) or set(data)!={"enabled","accepted","install_path","script","script_sha256","storage_check","storage_check_sha256","machine_identifier"} or data["enabled"] is not True or data["accepted"] is not True:
        raise ValueError("Plex recovery not accepted")
    if not isinstance(data["machine_identifier"],str) or not re.fullmatch(r"[A-Za-z0-9_-]{16,128}",data["machine_identifier"]):
        raise ValueError("Invalid Plex identity")
    for field in ("script","storage_check"):
        p=trusted_file(data[field])
        if not os.access(p,os.X_OK) or hashlib.sha256(p.read_bytes()).hexdigest()!=data[field+"_sha256"]:
            raise ValueError("Executable changed")
    root=Path(data["install_path"])
    if not root.is_absolute() or root.resolve()!=root or root.name!="PlexMediaServer" or root not in Path(data["script"]).parents:
        raise ValueError("Unexpected QPKG path")
    return data

def stopped():
    from resolver.distributed_stop import distributed_stop_active
    for path in (STOP,"/run/infraops-plex-stop"):
        try:
            os.lstat(path)
            return True
        except FileNotFoundError:
            continue
        except OSError:
            return True
    return distributed_stop_active("plex")

def run(args,timeout=5):
    r=subprocess.run(args,stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=timeout,env=ENV,check=True)
    if len(r.stdout)>4096:
        raise ValueError("Output limit")
    return r.stdout.decode().strip()

def qpkg_value(key):
    return run(["/sbin/getcfg","-f","/etc/config/qpkg.conf","PlexMediaServer",key])

def plex_application_healthy(config,connection=http.client.HTTPConnection):
    """Fixed local read-only identity endpoint. Never follow redirects or use tokens."""
    conn=None
    try:
        conn=connection("127.0.0.1",32400,timeout=3)
        conn.request("GET","/identity",headers={"Accept":"application/xml","Connection":"close"})
        reply=conn.getresponse()
        if reply.status!=200:
            return False
        raw=reply.read(8193)
        if len(raw)>8192 or b"<!" in raw:
            return False
        root=ET.fromstring(raw)
        return root.tag=="MediaContainer" and root.get("machineIdentifier")==config["machine_identifier"] and bool(root.get("version"))
    except Exception:
        return False
    finally:
        if conn is not None:
            conn.close()

def plex_observe(config):
    if stopped() or plex_config()!=config:
        return "blocked"
    if qpkg_value("Enable").upper()!="TRUE" or qpkg_value("Install_path")!=config["install_path"] or qpkg_value("Shell")!=config["script"]:
        return "blocked"
    if run([config["storage_check"]])!="healthy":
        return "blocked"
    expected=Path(config["install_path"])/"Plex Media Server"
    # Exact executable identity; unreadable process entries fail closed.
    matches=0
    for p in Path("/proc").iterdir():
        if not p.name.isdigit():
            continue
        try:
            target=os.readlink(p/"exe")
        except FileNotFoundError:
            continue
        except OSError:
            return "blocked"
        if target==str(expected):
            matches+=1
            continue
        if Path(target).name in ("Plex Media Server","Plex Media Server (deleted)"):
            return "blocked"
    if matches:
        return "healthy" if matches==1 and plex_application_healthy(config) else "blocked"
    # An occupied or ambiguous local endpoint must not trigger a start.
    try:
        with socket.create_connection(("127.0.0.1",32400),timeout=2):
            return "blocked"
    except ConnectionRefusedError:
        return "ready"
    except OSError:
        return "blocked"

def plex_apply(config,observe=plex_observe,runner=run,stop=stopped,sleep=time.sleep):
    if stop() or observe(config)!="ready" or stop():
        return False
    runner([config["script"],"start"],timeout=30)
    for i in range(5):
        if stop():
            return False
        if observe(config)=="healthy":
            return True
        if i<4:
            sleep(2)
    return False

def main():
    try:
        if os.geteuid()!=0 or len(sys.argv)!=3 or sys.argv[1] not in ("status","apply"):
            return 1
        config=plex_config()
        if sys.argv[2]!="plex":
            return 1
        if sys.argv[1]=="status":
            print(plex_observe(config))
            return 0
        fd=os.open(LOCKFILE,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            st=os.fstat(fd)
            if st.st_uid!=0 or not stat.S_ISREG(st.st_mode) or st.st_mode&0o077:
                return 1
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            if plex_apply(config):
                print("applied")
                return 0
        finally:
            os.close(fd)
    except Exception:
        pass
    return 1

if __name__=="__main__":
    sys.exit(main())
