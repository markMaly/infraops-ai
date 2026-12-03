"""Read-only certificate lifecycle monitoring of administrator-enrolled TLS endpoints."""
import json
import re
import socket
import ssl
import sqlite3
import time
import math
from contextlib import closing

def certificate_enrollment(entries):
    if not isinstance(entries,list) or len(entries)>20:
        raise ValueError("Invalid TLS enrollment")
    result={}
    for e in entries:
        if not isinstance(e,dict) or set(e)!={"id","host","port","server_name","warning_days","ca_file"}:
            raise ValueError("Invalid TLS specification")
        if not isinstance(e["id"],str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",e["id"]) or e["id"] in result:
            raise ValueError("Invalid TLS identity")
        for key in ("host","server_name"):
            if not isinstance(e[key],str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,252}",e[key]):
                raise ValueError("Invalid TLS hostname")
        if type(e["port"]) is not int or e["port"] not in (443,853,53443) or type(e["warning_days"]) is not int or not 1<=e["warning_days"]<=60:
            raise ValueError("Invalid TLS policy")
        if e["ca_file"] is not None and (not isinstance(e["ca_file"],str) or not re.fullmatch(r"/[A-Za-z0-9_./-]{1,255}",e["ca_file"])):
            raise ValueError("Invalid trusted CA path")
        result[e["id"]]=dict(e)
    return result

def certificate_read(spec):
    context=ssl.create_default_context(cafile=spec["ca_file"])
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    with socket.create_connection((spec["host"],spec["port"]),timeout=5) as conn:
        with context.wrap_socket(conn,server_hostname=spec["server_name"]) as tls:
            cert=tls.getpeercert()
            return ssl.cert_time_to_seconds(cert["notAfter"])

def certificate_observe(spec,reader=certificate_read,now=None):
    now=time.time() if now is None else now
    base={"id":spec["id"],"authority":"none","automatic_renewal":False}
    try:
        expiry=reader(spec)
        if type(expiry) not in (float,int) or not math.isfinite(expiry):
            raise ValueError("Invalid certificate expiry")
        remaining=expiry-now
        if remaining<=0:
            return {**base,"status":"expired","expiry":expiry,"verified_chain":False}
        return {**base,"status":"expiring" if remaining<=spec["warning_days"]*86400 else "healthy","expiry":expiry,"days_remaining":round(remaining/86400,2),"verified_chain":True}
    except ssl.SSLCertVerificationError as exc:
        # OpenSSL verification codes: 9 not yet valid, 10 expired, 62 hostname mismatch.
        status={9:"not_yet_valid",10:"expired",62:"hostname_mismatch"}.get(exc.verify_code,"chain_untrusted")
        return {**base,"status":status,"verified_chain":False}
    except (OSError,ValueError,KeyError,TypeError):
        return {**base,"status":"unavailable","verified_chain":False}

def certificate_collect(database,entries,reader=certificate_read,now=None):
    specs=certificate_enrollment(entries)
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("CREATE TABLE IF NOT EXISTS certificate_health(id TEXT PRIMARY KEY,observed REAL,result TEXT)")
        db.execute("CREATE TABLE IF NOT EXISTS certificate_history(seq INTEGER PRIMARY KEY,id TEXT,observed REAL,status TEXT,expiry REAL)")
    for ident,spec in specs.items():
        result=certificate_observe(spec,reader,now)
        stamp=time.time() if now is None else now
        with closing(sqlite3.connect(database)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            old=db.execute("SELECT observed,result FROM certificate_health WHERE id=?",(ident,)).fetchone()
            if old and old[0]>=stamp:
                continue
            previous=json.loads(old[1]) if old else {}
            if (previous.get("status"),previous.get("expiry"))!=(result["status"],result.get("expiry")):
                db.execute("INSERT INTO certificate_history(id,observed,status,expiry) VALUES (?,?,?,?)",(ident,stamp,result["status"],result.get("expiry")))
            db.execute("INSERT OR REPLACE INTO certificate_health VALUES (?,?,?)",(ident,stamp,json.dumps(result)))
    with closing(sqlite3.connect(database)) as db,db:
        for (ident,) in db.execute("SELECT id FROM certificate_health").fetchall():
            if ident not in specs:
                db.execute("DELETE FROM certificate_health WHERE id=?",(ident,))
        db.execute("DELETE FROM certificate_history WHERE seq < (SELECT COALESCE(MAX(seq),0)-9999 FROM certificate_history)")

def certificate_snapshot(database,now=None):
    now=time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='certificate_health'").fetchone():
            return []
        rows=db.execute("SELECT id,observed,result FROM certificate_health ORDER BY id LIMIT 20").fetchall()
    result=[]
    for ident,stamp,raw in rows:
        value=json.loads(raw)
        if not -5<=now-stamp<=1800:
            value={"status":"stale","authority":"none","automatic_renewal":False}
        elif value.get("expiry") is not None:
            value["days_remaining"]=round((value["expiry"]-now)/86400,2)
            if value["expiry"]<=now:
                value.update(status="expired",verified_chain=False)
        result.append({**value,"id":ident,"observed":stamp})
    return result

def certificate_health_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_CERTIFICATE_HEALTH_ENABLED")=="1":
                certificate_collect(DB,json.loads(os.environ.get("INFRAOPS_CERTIFICATE_ENROLLMENT","[]")))
        except Exception as exc:
            print("Certificate health:",type(exc).__name__,flush=True)
        time.sleep(600)
