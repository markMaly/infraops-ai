"""Host-side watchdog; independent of agent, Grafana and Prometheus.
Only explicit Full Auto enrollment allows starting existing stopped containers.
"""
import argparse
import contextlib
import fcntl
import json
import os
from pathlib import Path
import re
import sqlite3
import stat
import subprocess
import time
import urllib.error
import urllib.parse
import urllib.request

SERVICES={"prometheus":"/-/ready","grafana":"/api/health"}
STOP=Path("/run/infraops-executor/emergency-stop")
DEPLOY_STATE=Path("/var/lib/infraops-deploy/state.json")

class WatchdogNoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def watchdog_config(data):
    if not isinstance(data,dict) or set(data)!={"mode","services"} or data["mode"] not in ("observe","full") or not isinstance(data["services"],dict) or not set(data["services"])<=set(SERVICES):
        raise ValueError("Invalid watchdog configuration")
    for service,url in data["services"].items():
        if not isinstance(url,str):
            raise ValueError("Invalid readiness endpoint")
        p=urllib.parse.urlsplit(url)
        if p.scheme!="http" or p.hostname!="127.0.0.1" or p.username is not None or p.password is not None or p.query or p.fragment or p.path!=SERVICES[service] or p.port is None:
            raise ValueError("Explicit loopback readiness endpoint required")
    return data

def watchdog_probe(service,url):
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),WatchdogNoRedirect())
    try:
        with opener.open(url,timeout=3) as response:
            raw=response.read(4097)
            if response.status!=200 or len(raw)>4096:
                return "unknown"
            if service=="grafana":
                data=json.loads(raw)
                return "healthy" if isinstance(data,dict) and data.get("database")=="ok" else "unknown"
            return "healthy" if raw.strip()==b"Prometheus Server is Ready." else "unknown"
    except urllib.error.URLError as exc:
        # Only a definite refusal supports a stopped-container recovery. DNS,
        # timeout, redirects and ambiguous HTTP errors do not authorize a start.
        return "down" if isinstance(exc.reason,ConnectionRefusedError) else "unknown"
    except (OSError,ValueError):
        return "unknown"

def watchdog_docker(*args):
    result=subprocess.run(["/usr/bin/docker","--host","unix:///var/run/docker.sock",*args],stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=15,check=True,env={"PATH":"/usr/bin:/bin","HOME":"/root"})
    if len(result.stdout)>4096:
        raise ValueError("Docker response limit")
    return result.stdout.decode().strip()

def watchdog_inspect(service):
    if service not in SERVICES:
        raise ValueError("Unknown monitoring container")
    raw=watchdog_docker("inspect","--type","container","--format","{{.Id}}|{{.Name}}|{{.State.Status}}|{{.State.Running}}",service)
    ident,name,status,running=raw.split("|")
    if name!="/"+service or not re.fullmatch(r"[a-f0-9]{64}",ident) or running not in ("true","false"):
        raise ValueError("Invalid container identity")
    return ident,status,running=="true"

def watchdog_deployment_blocked():
    """An incomplete deployment or untrusted deployment state blocks recovery."""
    try:
        state=Path(os.environ.get("INFRAOPS_DEPLOY_STATE_PATH",str(DEPLOY_STATE)))
        if not state.is_absolute():
            return True
        for parent in state.parents:
            info=parent.lstat()
            if not stat.S_ISDIR(info.st_mode) or info.st_uid!=0 or info.st_mode&0o022:
                return True
        for suffix in (".pending",".lock"):
            try:
                Path(str(state)+suffix).lstat()
                return True
            except FileNotFoundError:
                pass
        info=state.lstat()
        return not (stat.S_ISREG(info.st_mode) and info.st_uid==0 and info.st_nlink==1 and not info.st_mode&0o077)
    except (OSError,ValueError):
        return True


def watchdog_stopped():
    if watchdog_deployment_blocked():
        return True
    try:
        from resolver.distributed_stop import distributed_stop_active
    except ImportError:
        return True
    for name in {str(STOP),os.environ.get("INFRAOPS_EXECUTOR_STOP_FILE",str(STOP))}:
        try:
            path=Path(name)
            if not path.is_absolute():
                return True
            path.lstat()
            return True
        except FileNotFoundError:
            continue
        except (OSError,ValueError):
            return True
    return distributed_stop_active("watchdog")

def watchdog_tick(database,config,inspect=watchdog_inspect,probe=watchdog_probe,start=None,stop=watchdog_stopped,clock=time.time,sleep=time.sleep):
    config=watchdog_config(config)
    start=start or (lambda ident:watchdog_docker("start",ident))
    results=[]
    with contextlib.closing(sqlite3.connect(database)) as db:
        with db:
            db.execute("CREATE TABLE IF NOT EXISTS watchdog_state(service TEXT PRIMARY KEY,container TEXT,failed INTEGER,observed REAL)")
            db.execute("CREATE TABLE IF NOT EXISTS watchdog_attempts(id INTEGER PRIMARY KEY,service TEXT,container TEXT,created REAL,status TEXT)")
        for service,url in config["services"].items():
            result={"service":service,"status":"unknown"}
            try:
                now=clock()
                before=inspect(service)
                health=probe(service,url)
                result["health"]=health
                ident,status,running=before
                failed=status=="exited" and running is False and health=="down"
                with db:
                    db.execute("BEGIN IMMEDIATE")
                    old=db.execute("SELECT container,failed,observed FROM watchdog_state WHERE service=?",(service,)).fetchone()
                    consecutive=old[1]+1 if failed and old and old[0]==ident and 20<=now-old[2]<=180 else int(failed)
                    db.execute("INSERT OR REPLACE INTO watchdog_state VALUES (?,?,?,?)",(service,ident,consecutive,now))
                if health=="healthy":
                    result["status"]="healthy" if running else "identity_or_endpoint_conflict"
                elif not failed:
                    result["status"]="unverified_failure"
                elif config["mode"]!="full" or stop() is not False:
                    result["status"]="observe_only"
                elif consecutive<2:
                    result["status"]="awaiting_confirmation"
                else:
                    with db:
                        db.execute("BEGIN IMMEDIATE")
                        blocked=db.execute("SELECT 1 FROM watchdog_attempts WHERE status NOT IN ('verified','blocked') OR (service=? AND created>?)",(service,now-3600)).fetchone()
                        if blocked:
                            result["status"]="quarantined_or_cooldown"
                            results.append(result)
                            continue
                        claim=db.execute("INSERT INTO watchdog_attempts(service,container,created,status) VALUES (?,?,?,'claimed')",(service,ident,now)).lastrowid
                    if stop() is not False or inspect(service)!=before or probe(service,url)!="down":
                        outcome="blocked"
                    else:
                        with db:
                            db.execute("UPDATE watchdog_attempts SET status='executing' WHERE id=?",(claim,))
                        try:
                            if stop() is not False:
                                outcome="blocked"
                            else:
                                start(ident)
                                outcome="verification_unknown"
                                for attempt in range(6):
                                    current=inspect(service)
                                    if current[0]!=ident:
                                        break
                                    if current[2] is True and probe(service,url)=="healthy":
                                        outcome="verified"
                                        break
                                    if attempt<5:
                                        sleep(5)
                        except Exception:
                            outcome="uncertain"
                    with db:
                        db.execute("UPDATE watchdog_attempts SET status=? WHERE id=?",(outcome,claim))
                    result["status"]=outcome
            except Exception:
                # Unknown observations must break consecutive failure confirmation.
                # Never remove durable claims: interrupted writes remain quarantined.
                with db:
                    db.execute("DELETE FROM watchdog_state WHERE service=?",(service,))
                result["status"]="unknown"
            results.append(result)
    return results

def private_watchdog_file(path):
    info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
        raise ValueError("Watchdog file must be private and owner controlled")

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("--config",type=Path,required=True)
    parser.add_argument("--state-dir",type=Path,required=True)
    args=parser.parse_args()
    private_watchdog_file(args.config)
    config=watchdog_config(json.loads(args.config.read_text()))
    directory=args.state_dir
    info=directory.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
        raise ValueError("Private state directory required")
    lock=os.open(directory/"watchdog.lock",os.O_CREAT|os.O_NOFOLLOW|os.O_RDWR,0o600)
    try:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        db=directory/"watchdog.sqlite"
        if not db.exists():
            fd=os.open(db,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            os.close(fd)
        private_watchdog_file(db)
        print(json.dumps(watchdog_tick(db,config)),flush=True)
    finally:
        os.close(lock)

if __name__=="__main__":
    main()
