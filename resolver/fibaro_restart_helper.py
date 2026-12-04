"""Opt-in HC3 Quick App recovery helper. One fixed, noncritical QA per host.
Firmware restart contract and independent probe scripts require local acceptance.
"""
import base64
import fcntl
import json
import os
import ssl
import stat
import subprocess
import sys
import urllib.request
from urllib.parse import urlsplit
from pathlib import Path
import hashlib
import time

CONFIG="/etc/infraops/fibaro-recovery.json"
LOCK="/run/infraops-fibaro-recovery.lock"
STOPS=("/run/infraops-executor/emergency-stop","/run/infraops-fibaro-stop")

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def stopped():
    from resolver.distributed_stop import distributed_stop_active
    for path in STOPS:
        try:
            os.lstat(path)
            return True
        except FileNotFoundError:
            continue
        except OSError:
            return True
    return distributed_stop_active("fibaro")

def private_config(path=CONFIG):
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"r") as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o077:
            raise ValueError("Private configuration required")
        return validate(json.loads(f.read(8193)))

def validate(c):
    keys={"enabled","accepted","critical","origin","id","name","type","username","password","ca_file","probe","probe_sha256","protected_ids","restart_contract"}
    if not isinstance(c,dict) or set(c)!=keys or c["enabled"] is not True or c["accepted"] is not True or c["critical"] is not False:
        raise ValueError("Quick App not accepted")
    if type(c["id"]) is not int or not 1<=c["id"]<=2147483647 or not isinstance(c["protected_ids"],list) or any(type(i) is not int for i in c["protected_ids"]) or c["id"] in c["protected_ids"]:
        raise ValueError("Protected or invalid identity")
    if c["restart_contract"]!="plugins-restart-id-v1":
        raise ValueError("Unaccepted firmware contract")
    for key in ("origin","name","type","username","password","probe","probe_sha256"):
        if not isinstance(c[key],str) or not c[key] or len(c[key])>1024:
            raise ValueError("Invalid binding")
    p=urlsplit(c["origin"])
    if p.scheme!="https" or not p.hostname or p.username or p.password or p.query or p.fragment or p.path not in ("","/"):
        raise ValueError("HTTPS origin required")
    if c["ca_file"] is not None and (not isinstance(c["ca_file"],str) or not Path(c["ca_file"]).is_absolute()):
        raise ValueError("Invalid CA path")
    return c

def request(c,method):
    context=ssl.create_default_context(cafile=c["ca_file"])
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=context))
    auth=base64.b64encode((c["username"]+":"+c["password"]).encode()).decode("ascii")
    path="/api/devices/"+str(c["id"]) if method=="GET" else "/api/plugins/restart"
    body=None if method=="GET" else json.dumps({"id":c["id"]}).encode()
    req=urllib.request.Request(c["origin"].rstrip("/")+path,data=body,headers={"Authorization":"Basic "+auth,"Accept":"application/json","Content-Type":"application/json"},method=method)
    with opener.open(req,timeout=5) as r:
        raw=r.read(65537)
        if len(raw)>65536:
            raise ValueError("Response limit")
        if method=="GET":
            if r.status!=200:
                raise ValueError("Identity unavailable")
            return json.loads(raw)
        return r.status in (200,202,204)

def identity(c,device):
    return isinstance(device,dict) and type(device.get("id")) is int and device["id"]==c["id"] and device.get("name")==c["name"] and device.get("type")==c["type"] and device.get("enabled") is True and isinstance(device.get("interfaces"),list) and "quickApp" in device["interfaces"]

def probe(c):
    p=Path(c["probe"])
    if not p.is_absolute() or p.resolve()!=p:
        return "blocked"
    for part in (p,*p.parents):
        st=part.lstat()
        if st.st_uid!=0 or st.st_mode&0o022:
            return "blocked"
    if not stat.S_ISREG(p.lstat().st_mode) or hashlib.sha256(p.read_bytes()).hexdigest()!=c["probe_sha256"]:
        return "blocked"
    # Local checker must independently verify all dependencies AND functional health.
    r=subprocess.run([str(p)],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=5,env={"PATH":"/usr/bin:/bin","HOME":"/root"})
    return r.stdout.decode().strip() if r.returncode==0 and len(r.stdout)<=32 else "blocked"

def observe(c,api=request,checker=probe,stop=stopped):
    try:
        if stop() or not identity(c,api(c,"GET")):
            return "blocked"
        result=checker(c)
        return {"healthy":"healthy","dependencies_healthy_qa_failed":"ready"}.get(result,"blocked")
    except Exception:
        return "blocked"

def apply(c,api=request,checker=probe,stop=stopped,sleep=time.sleep,reload=private_config):
    if observe(c,api,checker,stop)!="ready":
        return False
    if reload()!=c or observe(c,api,checker,stop)!="ready" or stop():
        return False
    if api(c,"POST") is not True:
        return False
    for i in range(3):
        if observe(c,api,checker,stop)=="healthy":
            return True
        if i<2:
            sleep(1)
    return False

def main():
    try:
        if os.geteuid()!=0 or len(sys.argv)!=3 or sys.argv[1] not in ("status","apply"):
            return 1
        c=private_config()
        if sys.argv[2]!=str(c["id"]):
            return 1
        if sys.argv[1]=="status":
            print(observe(c))
            return 0
        fd=os.open(LOCK,os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
        try:
            st=os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o077:
                return 1
            fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
            if apply(c):
                print("applied")
                return 0
        finally:
            os.close(fd)
    except Exception:
        pass
    return 1

if __name__=="__main__":
    sys.exit(main())
