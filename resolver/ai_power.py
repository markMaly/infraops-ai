"""Opt-in local AI host wake-up and durable activity accounting.

No remote shutdown is authorized by an idle timer alone. Uncertain requests
retain their lease until an operator establishes remote quiescence.
"""
import contextlib
import ipaddress
import os
import re
import socket
import sqlite3
import time
import uuid
from contextlib import closing

def ai_power_schema(db):
    db.execute("CREATE TABLE IF NOT EXISTS ai_power_jobs (id TEXT PRIMARY KEY,kind TEXT NOT NULL,state TEXT NOT NULL,started REAL NOT NULL,finished REAL)")
    db.execute("CREATE TABLE IF NOT EXISTS ai_power_wake (id INTEGER PRIMARY KEY CHECK(id=1),requested REAL NOT NULL)")
    db.execute("CREATE TABLE IF NOT EXISTS ai_power_gate (id INTEGER PRIMARY KEY CHECK(id=1),state TEXT NOT NULL,updated REAL NOT NULL)")

def wol_packet(mac):
    if not isinstance(mac,str) or not re.fullmatch(r"(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}",mac):
        raise ValueError("Invalid enrolled MAC")
    raw=bytes.fromhex(mac.replace(":",""))
    if raw[0]&1 or raw==bytes(6):
        raise ValueError("Unicast MAC required")
    return bytes([255])*6+raw*16

def send_ai_wake(mac,broadcast,network):
    subnet=ipaddress.IPv4Network(network,strict=True)
    addr=ipaddress.IPv4Address(broadcast)
    if not subnet.is_private or not 8<=subnet.prefixlen<=30 or addr!=subnet.broadcast_address:
        raise ValueError("Explicit private subnet broadcast required")
    packet=wol_packet(mac)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET,socket.SO_BROADCAST,1)
        sock.settimeout(2)
        if sock.sendto(packet,(str(addr),9))!=len(packet):
            raise OSError("Incomplete wake packet")

def ai_power_claim_wake(database,now=None):
    now=time.time() if now is None else now
    with closing(sqlite3.connect(database,timeout=5)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        ai_power_schema(db)
        row=db.execute("SELECT requested FROM ai_power_wake WHERE id=1").fetchone()
        if row and now-row[0]<120:
            return False
        db.execute("INSERT OR REPLACE INTO ai_power_wake VALUES (1,?)",(now,))
        return True

def ai_power_begin(database,kind):
    if kind not in ("inference","benchmark","training"):
        raise ValueError("Invalid AI work type")
    ident=uuid.uuid4().hex
    with closing(sqlite3.connect(database,timeout=5)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        ai_power_schema(db)
        row=db.execute("SELECT state FROM ai_power_gate WHERE id=1").fetchone()
        if row and row[0]!="open":
            raise RuntimeError("AI host admission closed")
        db.execute("INSERT INTO ai_power_jobs VALUES (?,?,'active',?,NULL)",(ident,kind,time.time()))
    return ident

def ai_power_finish(database,ident,confirmed):
    with closing(sqlite3.connect(database,timeout=5)) as db,db:
        db.execute("UPDATE ai_power_jobs SET state=?,finished=? WHERE id=? AND state='active'",("finished" if confirmed is True else "uncertain",time.time(),ident))

@contextlib.contextmanager
def ai_power_activity(database,kind):
    if os.environ.get("INFRAOPS_AI_POWER_ENABLED")!="1":
        yield
        return
    ident=ai_power_begin(database,kind)
    confirmed=False
    try:
        yield
        confirmed=True
    finally:
        ai_power_finish(database,ident,confirmed)

def ai_power_ensure_ready(database,endpoint,model,probe=None,clock=time.monotonic,sleep=time.sleep,wake=send_ai_wake):
    if os.environ.get("INFRAOPS_AI_POWER_ENABLED")!="1":
        return
    if probe is None:
        if "local_ai_probe" in globals():
            probe=local_ai_probe
        else:
            from .local_ai_probe import local_ai_probe as probe
    status=probe(endpoint,model).get("status")
    if status=="model_available":
        return
    if status!="unavailable":
        raise RuntimeError("AI model or endpoint not ready")
    if ai_power_claim_wake(database):
        wake(os.environ["INFRAOPS_AI_WOL_MAC"],os.environ["INFRAOPS_AI_WOL_BROADCAST"],os.environ["INFRAOPS_AI_WOL_NETWORK"])
    # Bounded by attempts as well as elapsed time.
    deadline=clock()+90
    for _ in range(18):
        if clock()>=deadline:
            break
        sleep(5)
        if probe(endpoint,model).get("status")=="model_available":
            return
    raise RuntimeError("AI host readiness timeout")

def ai_power_snapshot(database,now=None):
    now=time.time() if now is None else now
    with closing(sqlite3.connect(database,timeout=5)) as db,db:
        ai_power_schema(db)
        counts=dict(db.execute("SELECT state,COUNT(*) FROM ai_power_jobs GROUP BY state"))
        row=db.execute("SELECT requested FROM ai_power_wake WHERE id=1").fetchone()
        gate=db.execute("SELECT state FROM ai_power_gate WHERE id=1").fetchone()
        last=db.execute("SELECT MAX(finished) FROM ai_power_jobs").fetchone()[0]
    return {"enabled":os.environ.get("INFRAOPS_AI_POWER_ENABLED")=="1","active":counts.get("active",0),"uncertain":counts.get("uncertain",0),"last_wake":row[0] if row else None,"idle_seconds":max(0,now-last) if last is not None and not counts.get("active") and not counts.get("uncertain") else None,"admission":gate[0] if gate else "open","automatic_shutdown":False,"authority":"none"}


def ai_power_shutdown_if_idle(database,remote_drain,remote_shutdown,*,idle_seconds=1800,now=None):
    """Trusted host adapter contract. Drain must atomically deny ALL remote work.

    No adapter is registered by default. A remote timeout leaves admission
    closed until the operator independently reconciles the host.
    """
    import math
    now=time.time() if now is None else now
    if type(idle_seconds) is not int or not 300<=idle_seconds<=86400 or not math.isfinite(now):
        raise ValueError("Invalid idle policy")
    with closing(sqlite3.connect(database,timeout=5)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        ai_power_schema(db)
        gate=db.execute("SELECT state FROM ai_power_gate WHERE id=1").fetchone()
        if gate and gate[0]!="open":
            return "blocked"
        if db.execute("SELECT 1 FROM ai_power_jobs WHERE state!='finished' LIMIT 1").fetchone():
            return "busy"
        last=db.execute("SELECT MAX(finished) FROM ai_power_jobs").fetchone()[0]
        if last is None or not 0<=last<=now-idle_seconds:
            return "not_idle"
        db.execute("INSERT OR REPLACE INTO ai_power_gate VALUES (1,'draining',?)",(now,))
    state="uncertain"
    try:
        # Remote adapter must retain an exclusive drain fence until shutdown.
        fence=remote_drain()
        if not isinstance(fence,str) or not re.fullmatch(r"[a-f0-9]{64}",fence):
            return "uncertain"
        if remote_shutdown(fence) is True:
            state="shutdown_requested"
        return state
    finally:
        with closing(sqlite3.connect(database,timeout=5)) as db,db:
            db.execute("UPDATE ai_power_gate SET state=?,updated=? WHERE id=1 AND state='draining'",(state,time.time()))


def ai_power_reconcile(database,expected_state,expected_updated,remote_quiescent):
    """Offline trusted operator boundary; no automatic lease expiry or replay."""
    if expected_state not in ("open","uncertain","draining","shutdown_requested") or not callable(remote_quiescent):
        raise ValueError("Invalid power reconciliation")
    with closing(sqlite3.connect(database,timeout=5)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        ai_power_schema(db)
        row=db.execute("SELECT state,updated FROM ai_power_gate WHERE id=1").fetchone()
        if row!=(expected_state,expected_updated):
            return "conflict"
        if remote_quiescent() is not True:
            return "blocked"
        db.execute("UPDATE ai_power_jobs SET state='finished',finished=? WHERE state IN ('active','uncertain')",(time.time(),))
        db.execute("UPDATE ai_power_gate SET state='open',updated=? WHERE id=1",(time.time(),))
    return "reconciled"
