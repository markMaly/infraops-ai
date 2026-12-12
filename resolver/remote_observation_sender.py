"""Observation-only remote sender. No command receiver or execution interface."""
import contextlib
import hashlib
import hmac
import json
import math
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import time
import urllib.request
import urllib.parse
import ssl

KINDS={"observation","health","inventory","diagnostic"}
MAX_QUEUE=256

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def sender_config(config):
    if not isinstance(config,dict) or set(config)!={"agent_id","origin","secret"}:
        raise ValueError("Invalid sender configuration")
    if not isinstance(config["agent_id"],str) or not re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}",config["agent_id"]):
        raise ValueError("Invalid agent ID")
    if not isinstance(config["secret"],str) or len(config["secret"].encode())<32:
        raise ValueError("Invalid transport key")
    origin=urllib.parse.urlsplit(config["origin"])
    if origin.scheme!="https" or not origin.hostname or origin.username is not None or origin.password is not None or origin.path not in ("","/") or origin.query or origin.fragment:
        raise ValueError("HTTPS origin required")
    return config

def sender_request(config,payload,mac):
    context=ssl.create_default_context()
    context.minimum_version=ssl.TLSVersion.TLSv1_2
    opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),NoRedirect(),urllib.request.HTTPSHandler(context=context))
    raw=json.dumps(payload,separators=(",",":"),allow_nan=False).encode()
    if len(raw)>20000:
        raise ValueError("Batch exceeds ingress limit")
    req=urllib.request.Request(config["origin"].rstrip("/")+"/remote-site-observations",data=raw,headers={"Content-Type":"application/json","X-InfraOps-MAC":mac},method="POST")
    with opener.open(req,timeout=10) as response:
        raw=response.read(4097)
        if response.status!=200 or len(raw)>4096:
            raise ValueError("Unconfirmed delivery")
    return json.loads(raw)

class ObservationQueue:
    def __init__(self,path,config):
        self.config=sender_config(config)
        self.path=Path(path)
        # Caller provisions a private directory on a persistent filesystem.
        info=self.path.parent.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:
            raise ValueError("Private queue directory required")
        try:
            fd=os.open(self.path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            os.close(fd)
        except FileExistsError:
            pass
        info=self.path.lstat()
        if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077 or info.st_nlink!=1:
            raise ValueError("Private queue file required")
        with contextlib.closing(sqlite3.connect(self.path)) as db,db:
            db.execute("CREATE TABLE IF NOT EXISTS sender_queue(id INTEGER PRIMARY KEY AUTOINCREMENT,event TEXT NOT NULL)")
            db.execute("CREATE TABLE IF NOT EXISTS sender_identity(id INTEGER PRIMARY KEY CHECK(id=1),agent TEXT NOT NULL,origin TEXT NOT NULL)")
            db.execute("INSERT OR IGNORE INTO sender_identity VALUES (1,?,?)",(self.config["agent_id"],self.config["origin"]))
            if db.execute("SELECT agent,origin FROM sender_identity").fetchone()!=(self.config["agent_id"],self.config["origin"]):
                raise ValueError("Queue enrollment changed")
    def enqueue(self,kind,payload,observed):
        if kind not in KINDS or not isinstance(payload,dict) or type(observed) not in (int,float) or not math.isfinite(observed) or observed<0 or observed>time.time()+5:
            raise ValueError("Invalid observation")
        # All queued events are historical, even if sent immediately.
        event=json.dumps({"kind":kind,"payload":payload,"observed":observed,"held_during_outage":True},allow_nan=False,separators=(",",":"))
        if len(event.encode())>4096:
            raise ValueError("Observation exceeds size limit")
        with contextlib.closing(sqlite3.connect(self.path)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT COUNT(*) FROM sender_queue").fetchone()[0]>=MAX_QUEUE:
                raise BufferError("Observation queue full")
            return db.execute("INSERT INTO sender_queue(event) VALUES (?)",(event,)).lastrowid
    def flush(self,request=sender_request,clock=time.time):
        with contextlib.closing(sqlite3.connect(self.path)) as db:
            rows=db.execute("SELECT id,event FROM sender_queue ORDER BY id LIMIT 4").fetchall()
        if not rows:
            return {"status":"empty","delivered":0}
        observed=clock()
        if type(observed) not in (int,float) or not math.isfinite(observed) or observed<0:
            raise ValueError("Invalid clock")
        # A fresh envelope never refreshes the source timestamp or live evidence.
        body={"events":[json.loads(r[1]) for r in rows],"connectivity_up":True,"observed":observed,"nonce":secrets.token_hex(16)}
        canonical=json.dumps(body,sort_keys=True,separators=(",",":"),allow_nan=False).encode()
        agent=self.config["agent_id"]
        mac=hmac.new(self.config["secret"].encode(),agent.encode()+b"\n"+canonical,hashlib.sha256).hexdigest()
        result=request(self.config,{"agent_id":agent,**body},mac)
        if not isinstance(result,dict) or result.get("agent_id")!=agent or result.get("accepted") is not True or result.get("applied") is not True or result.get("status")!="accepted" or result.get("authority")!="none":
            return {"status":"unconfirmed","delivered":0}
        with contextlib.closing(sqlite3.connect(self.path)) as db,db:
            db.executemany("DELETE FROM sender_queue WHERE id=?",[(r[0],) for r in rows])
        return {"status":"delivered","delivered":len(rows)}
