#!/usr/bin/env python3
"""Observation-only remote-site service; no inbound listener or execution API."""
import argparse
import fcntl
import hashlib
import hmac
import ipaddress
import json
import os
from pathlib import Path
import secrets
import socket
import stat
import time

from resolver.remote_observation_sender import ObservationQueue,sender_config,sender_request

def load_remote_config(path):
    path=Path(path)
    if not path.is_absolute() or path.resolve()!=path:
        raise ValueError("Canonical configuration path required")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        info=os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_uid not in (0,os.geteuid()) or info.st_mode&0o077 or info.st_nlink!=1:
            raise ValueError("Private configuration required")
        raw=stream.read(16385)
    if len(raw)>16384:
        raise ValueError("Configuration too large")
    config=json.loads(raw)
    if not isinstance(config,dict) or set(config)!={"agent_id","origin","secret","targets","interval_seconds"}:
        raise ValueError("Invalid service configuration")
    sender_config({k:config[k] for k in ("agent_id","origin","secret")})
    if type(config["interval_seconds"]) is not int or not 30<=config["interval_seconds"]<=300:
        raise ValueError("Invalid interval")
    targets=config["targets"]
    if not isinstance(targets,list) or not 1<=len(targets)<=8:
        raise ValueError("Explicit local targets required")
    seen=set()
    import re
    for target in targets:
        if not isinstance(target,dict) or set(target)!={"id","address","port"} or not isinstance(target["id"],str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,48}",target["id"]):
            raise ValueError("Invalid local target")
        addr=ipaddress.IPv4Address(target["address"])
        if not addr.is_private or addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified or type(target["port"]) is not int or not 1<=target["port"]<=65535 or target["id"] in seen:
            raise ValueError("Invalid local TCP target")
        seen.add(target["id"])
    return config

def tcp_probe(target):
    try:
        with socket.create_connection((target["address"],target["port"]),timeout=2):
            return True
    except OSError:
        return None

def collect_remote_health(config,probe=tcp_probe,clock=time.time):
    rows=[]
    for target in config["targets"]:
        try:
            value=probe(target)
        except Exception:
            value=None
        rows.append({"id":target["id"],"tcp_reachable":value if type(value) is bool else None,"observed":clock()})
    return {"type":"tcp_reachability","targets":rows,"application_health_verified":False,"authority":"none"}

def tick(queue,config,request=sender_request,probe=tcp_probe,clock=time.time):
    # First drain at most one historical batch. A failed drain does not
    # prevent the newest observation being retained locally.
    try:
        queue.flush(request,clock)
    except Exception:
        pass
    payload=collect_remote_health(config,probe,clock)
    observed=clock()
    body={"events":[{"kind":"health","payload":payload,"observed":observed,"held_during_outage":False}],"connectivity_up":True,"observed":observed,"nonce":secrets.token_hex(16)}
    transport={k:config[k] for k in ("agent_id","origin","secret")}
    mac=hmac.new(transport["secret"].encode(),transport["agent_id"].encode()+b"\n"+json.dumps(body,sort_keys=True,separators=(",",":"),allow_nan=False).encode(),hashlib.sha256).hexdigest()
    try:
        ack=request(transport,{"agent_id":transport["agent_id"],**body},mac)
        if isinstance(ack,dict) and ack.get("agent_id")==transport["agent_id"] and ack.get("accepted") is True and ack.get("applied") is True and ack.get("status")=="accepted" and ack.get("authority")=="none":
            return "delivered"
    except Exception:
        pass
    try:
        queue.enqueue("health",payload,observed)
        return "buffered"
    except BufferError:
        # Preserve existing evidence and surface loss rather than quietly evict.
        return "queue_full"

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--config",required=True,type=Path)
    parser.add_argument("--queue",required=True,type=Path)
    parser.add_argument("--once",action="store_true")
    args=parser.parse_args()
    os.umask(0o077)
    config=load_remote_config(args.config)
    queue=ObservationQueue(args.queue,{k:config[k] for k in ("agent_id","origin","secret")})
    fd=os.open(str(args.queue)+".service-lock",os.O_CREAT|os.O_RDWR|os.O_NOFOLLOW,0o600)
    try:
        fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
        while True:
            status=tick(queue,config)
            print("remote observation:",status,flush=True)
            if args.once:
                return
            time.sleep(config["interval_seconds"])
    finally:
        os.close(fd)

if __name__=="__main__":
    main()
