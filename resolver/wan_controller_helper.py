"""Opt-in recovery of one existing RouterOS Multi-WAN scheduler.

No route edits, script installation, forced failback or arbitrary commands.
The operator must accept the exact scheduler event and script revision.
"""
import hashlib
import json
import os
import re
import stat
import subprocess
import sys
import time
import fcntl
from pathlib import Path

CONFIG="/etc/infraops/wan-recovery.json"
LOCK="/run/infraops-wan-recovery.lock"
WAN_WRITE_ACCEPTANCE="/etc/infraops/wan-write-acceptance.json"
STOPS=("/run/infraops-executor/emergency-stop","/run/infraops-wan-stop")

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
    return distributed_stop_active("wan")

def validate(c):
    keys={"enabled","accepted","management_independent","alias","identity","scheduler","script","script_sha256","policy","interval","probe","probe_sha256"}
    if not isinstance(c,dict) or set(c)!=keys or any(c[k] is not True for k in ("enabled","accepted","management_independent")):
        raise ValueError("WAN recovery not accepted")
    for k in ("alias","identity","scheduler","script"):
        if not isinstance(c[k],str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",c[k]):
            raise ValueError("Invalid selector")
    for k in ("script_sha256","probe_sha256"):
        if not isinstance(c[k],str) or not re.fullmatch(r"[a-f0-9]{64}",c[k]):
            raise ValueError("Invalid digest")
    if not isinstance(c["policy"],str) or not re.fullmatch(r"[a-z,-]{1,128}",c["policy"]) or not isinstance(c["interval"],str) or not re.fullmatch(r"[0-9]{2}:[0-9]{2}:[0-9]{2}",c["interval"]) or c["interval"]=="00:00:00":
        raise ValueError("Invalid scheduler contract")
    if not isinstance(c["probe"],str) or not Path(c["probe"]).is_absolute():
        raise ValueError("Invalid probe")
    return c

def load():
    fd=os.open(CONFIG,os.O_RDONLY|os.O_NOFOLLOW)
    with os.fdopen(fd,"r") as f:
        st=os.fstat(f.fileno())
        if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o077:
            raise ValueError("Private configuration required")
        return validate(json.loads(f.read(8193)))

def write_accepted(c,path=WAN_WRITE_ACCEPTANCE):
    """Separate, expiring operator acceptance of the exact reviewed contract."""
    try:
        fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW)
        with os.fdopen(fd,"r") as f:
            st=os.fstat(f.fileno())
            if not stat.S_ISREG(st.st_mode) or st.st_uid!=0 or st.st_mode&0o077:
                return False
            a=json.loads(f.read(4097))
        expected=hashlib.sha256(json.dumps(c,sort_keys=True,separators=(",",":")).encode()).hexdigest()
        now=time.time()
        return (isinstance(a,dict) and set(a)=={"contract_sha256","accepted_at","expires_at","isolated_test_passed","exclusive_change_window"}
                and a["contract_sha256"]==expected and a["isolated_test_passed"] is True
                and a["exclusive_change_window"] is True
                and type(a["accepted_at"]) in (int,float) and type(a["expires_at"]) in (int,float)
                and 0<=now-a["accepted_at"]<=86400 and now<a["expires_at"]<=a["accepted_at"]+86400)
    except Exception:
        return False

def prefix(c):
    return (':if ([/system identity get name] != "'+c["identity"]+'") do={ :error "identity" }; '
      ':local s [/system scheduler find where name="'+c["scheduler"]+'"]; '
      ':local p [/system script find where name="'+c["script"]+'"]; '
      ':if ([:len $s] != 1 || [:len $p] != 1) do={ :error "selector" }; '
      ':if ([/system scheduler get $s on-event] != "'+c["script"]+'") do={ :error "event" }; '
      ':if ([:tostr [/system scheduler get $s interval]] != "'+c["interval"]+'") do={ :error "interval" }; '
      ':if ([:tostr [/system scheduler get $s policy]] != "'+c["policy"]+'") do={ :error "policy" }; ')

def ssh(c,command):
    # AUD-R3-01 B+C: Paramiko (or hermetic stub). Never OpenSSH client.
    from resolver.ssh_transport import run_ssh_alias
    result=run_ssh_alias(Path("/etc/infraops/wan-ssh.conf"),c["alias"],command,timeout=8,output_limit=65536)
    if result.timed_out or result.exit_code not in (0,):
        raise RuntimeError("SSH failed")
    if len(result.stdout)>65536:
        raise ValueError("Output limit")
    return result.stdout

def read(c,transport=ssh):
    raw=transport(c,prefix(c)+':put ([:tostr $s].",".[:tostr [/system scheduler get $s disabled]].",".[:tostr [/system scheduler get $s run-count]]); :put [/system script get $p source]')
    header,source=raw.split(b"\n",1)
    ident,disabled,count=header.decode("ascii").strip().split(",")
    if not re.fullmatch(r"\*[A-Fa-f0-9]{1,16}",ident) or disabled not in ("true","false") or not re.fullmatch(r"[0-9]{1,12}",count):
        raise ValueError("Unknown scheduler state")
    # Hash exact SSH output, including trailing newline; no source is logged.
    if hashlib.sha256(source).hexdigest()!=c["script_sha256"]:
        raise ValueError("Script revision changed")
    return ident,disabled=="true",int(count),source

def probe(c):
    p=Path(c["probe"])
    if p.resolve()!=p:
        return "blocked"
    for part in (p,*p.parents):
        st=part.lstat()
        if st.st_uid!=0 or st.st_mode&0o022:
            return "blocked"
    if not stat.S_ISREG(p.lstat().st_mode) or hashlib.sha256(p.read_bytes()).hexdigest()!=c["probe_sha256"]:
        return "blocked"
    r=subprocess.run([str(p)],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=5,env={"PATH":"/usr/bin:/bin","HOME":"/root"})
    return r.stdout.decode().strip() if r.returncode==0 and len(r.stdout)<=64 else "blocked"

def observe(c,reader=read,checker=probe,stop=stopped):
    try:
        if stop():
            return "blocked"
        state=reader(c)
        health=checker(c)
        if state[1] and health=="primary_failed_backup_healthy_client_failed":
            return "ready"
        if not state[1] and health=="client_healthy_backup_active":
            return "healthy"
    except Exception:
        pass
    return "blocked"

def enable(c,state,transport=ssh):
    ident,disabled,count,source=state
    if not disabled or not re.fullmatch(r"\*[A-Fa-f0-9]{1,16}",ident) or type(count) is not int or count<0:
        return False
    # Compare script bytes again inside RouterOS, not just in an earlier SSH read.
    # RouterOS string hex escapes avoid embedding raw script code.
    if not source.endswith(b"\n"):
        return False
    literal="".join("\\"+format(b,"02X") for b in source[:-1])
    command=prefix(c)+':if ([:tostr $s] != "'+ident+'" || [/system scheduler get $s disabled] != true || [/system scheduler get $s run-count] != '+str(count)+') do={ :error "state changed" }; :if ([/system script get $p source] != "'+literal+'") do={ :error "script changed" }; /system scheduler set $s disabled=no; :put "enabled"'
    return transport(c,command).strip()==b"enabled"

def apply(c,reader=read,checker=probe,writer=enable,stop=stopped,reload=load,sleep=time.sleep,acceptance=write_accepted):
    if stop() or reload()!=c or acceptance(c) is not True:
        return False
    before=reader(c)
    if not before[1] or checker(c)!="primary_failed_backup_healthy_client_failed" or stop() or reload()!=c or reader(c)!=before or stop():
        return False
    if checker(c)!="primary_failed_backup_healthy_client_failed" or acceptance(c) is not True or stop():
        return False
    if writer(c,before) is not True:
        return False
    for i in range(3):
        if stop():
            return False
        current=reader(c)
        if current[0]!=before[0] or current[3]!=before[3] or current[1]:
            return False
        if current[2]>before[2] and checker(c)=="client_healthy_backup_active":
            return True
        if i<2:
            sleep(2)
    return False

def main():
    try:
        if os.geteuid()!=0 or len(sys.argv)!=3 or sys.argv[1] not in ("status","apply"):
            return 1
        c=load()
        if sys.argv[2]!=c["scheduler"]:
            return 1
        if sys.argv[1]=="status":
            state=observe(c)
            print("blocked" if state=="ready" and not write_accepted(c) else state)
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
