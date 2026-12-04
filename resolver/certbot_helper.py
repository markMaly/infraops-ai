"""Opt-in host-side Certbot renewal for an existing, explicitly enrolled lineage.

No force-renewal, new certificate issuance, private key access, or custom shell.
Existing Certbot renewal configuration and deploy hooks must be accepted separately.
"""
import json
import os
import re
import ssl
import socket
import stat
import subprocess
import time
import sys
import fcntl

CONFIG="/etc/infraops/certificate-renewal.json"
STOP="/run/infraops-certificate-stop"
LOCKFILE="/run/infraops-certificate-renewal.lock"

def certbot_helper_config(path=CONFIG):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"r",encoding="utf-8") as f:
        info=os.fstat(f.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=0 or info.st_mode&0o077:
            raise ValueError("Private root configuration required")
        data=json.loads(f.read(4097))
    if not isinstance(data,dict) or set(data)!={"enabled","accepted","lineage","host","server_name","port","warning_days"} or data["enabled"] is not True or data["accepted"] is not True:
        raise ValueError("Renewal not accepted")
    for k in ("lineage","host","server_name"):
        if not isinstance(data[k],str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,127}",data[k]):
            raise ValueError("Invalid renewal identity")
    if type(data["port"]) is not int or data["port"] not in (443,853,53443) or type(data["warning_days"]) is not int or not 1<=data["warning_days"]<=30:
        raise ValueError("Invalid renewal policy")
    return data

def certbot_helper_expiry(config):
    context=ssl.create_default_context()
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    with socket.create_connection((config["host"],config["port"]),timeout=5) as conn:
        with context.wrap_socket(conn,server_hostname=config["server_name"]) as tls:
            return ssl.cert_time_to_seconds(tls.getpeercert()["notAfter"])

def certbot_helper_status(config,reader=certbot_helper_expiry,now=None):
    now=time.time() if now is None else now
    try:
        expiry=reader(config)
        if expiry<=now:
            return "blocked"
        return "ready" if expiry-now<=config["warning_days"]*86400 else "healthy"
    except Exception:
        return "blocked"

def certbot_helper_stopped():
    from resolver.distributed_stop import distributed_stop_active
    for path in (STOP,"/run/infraops-executor/emergency-stop"):
        try:
            os.lstat(path)
            return True
        except FileNotFoundError:
            continue
        except (OSError,ValueError):
            return True
    return distributed_stop_active("certificate")

def certbot_helper_apply(config,reader=certbot_helper_expiry,runner=subprocess.run,stop=certbot_helper_stopped,clock=time.time):
    if stop() or certbot_helper_status(config,reader,clock())!="ready":
        return False
    before=reader(config)
    if stop():
        return False
    result=runner(["/usr/bin/certbot","renew","--cert-name",config["lineage"],"--non-interactive"],stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=180,check=False)
    if result.returncode!=0:
        return False
    after=reader(config)
    return after>before and after-clock()>config["warning_days"]*86400

def certbot_helper_main():
    try:
        if os.geteuid()!=0 or len(sys.argv)!=3 or sys.argv[1] not in ("status","apply"):
            return 1
        config=certbot_helper_config()
        if sys.argv[2]!=config["lineage"]:
            return 1
        if sys.argv[1]=="status":
            print("blocked" if certbot_helper_stopped() else certbot_helper_status(config))
            return 0
        fd=os.open(LOCKFILE,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            info=os.fstat(fd)
            if info.st_uid!=0 or not stat.S_ISREG(info.st_mode) or info.st_mode&0o077:
                return 1
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            if certbot_helper_apply(config):
                print("applied")
                return 0
            return 1
        finally:
            os.close(fd)
    except Exception:
        return 1

if __name__=="__main__":
    sys.exit(certbot_helper_main())
