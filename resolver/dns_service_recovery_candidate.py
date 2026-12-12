"""Isolated DNS start-only candidate. No production transport or authority.

Injected callbacks are lab-only. A durable reservation remains even after
successful verification until an authorized dns_operator_release is recorded.
"""
import math
import re
import sqlite3
import time
from contextlib import closing
from .dns_peer_protection import reserve, mark_uncertain
from .dns_recovery_fencing import issue, owns
from .dns_recovery_verification import record
from copy import deepcopy
from .dns_failure_detection import classify
from .dns_live_probe import dns_probe_enrollment


def execute(database,role,dispatch,enrollment,*,observe,admit,start,clock=time.time,baseline=None,collect_verification=None):
    if role not in ("dns1","dns2") or not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
        return "blocked"
    strict=baseline is not None or collect_verification is not None
    if strict and (not isinstance(baseline,dict) or not callable(collect_verification)):
        return "blocked"
    claimed=False
    try:
        approved=deepcopy(baseline) if strict else None
        targets=dns_probe_enrollment(enrollment)
        target=next(t for t in targets if t["role"]==role)
        peer="dns2" if role=="dns1" else "dns1"
        def evidence():
            data=observe()
            if not isinstance(data,dict) or set(data)!={"plain","encrypted","services"}:
                raise ValueError("Invalid observations")
            return data
        def eligible(data,now):
            members=classify(targets,data["plain"],data["encrypted"],data["services"],now=now)["members"]
            return (members[role]["state"]=="STOPPED_SERVICE_SUSPECTED"
                    and members[peer]["classic_healthy"] and members[peer]["process"]=="running")
        first=evidence()
        if admit(dict(target),dispatch) is not True:
            return "blocked"
        now=clock()
        if not reserve(database,role,dispatch,targets,first["plain"],first["encrypted"],first["services"],now=now):
            return "blocked"
        claimed=True
        second=evidence()
        now=clock()
        if not eligible(second,now) or admit(dict(target),dispatch) is not True:
            return "blocked_reserved"
        # Persist an execution marker before any external side effect.
        with closing(sqlite3.connect(database,timeout=2)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            if db.execute("SELECT role,dispatch,state FROM dns_recovery_reservation WHERE slot=1").fetchall()!=[(role,dispatch,"claimed")]:
                return "uncertain"
            db.execute("""CREATE TABLE IF NOT EXISTS dns_recovery_attempts(
                dispatch TEXT PRIMARY KEY NOT NULL,role TEXT NOT NULL,
                started REAL NOT NULL,state TEXT NOT NULL)""")
            started=clock()
            if type(started) not in (int,float) or not math.isfinite(started) or not eligible(second,started):
                return "blocked_reserved"
            db.execute("INSERT INTO dns_recovery_attempts VALUES (?,?,?,'executing')",(dispatch,role,started))
            token=issue(db,role,dispatch,started)
        # Refresh both peers after the durable execution marker. The database
        # transaction may have delayed dispatch or the healthy peer may have failed.
        final=evidence()
        if not eligible(final,clock()):
            mark_uncertain(database,role,dispatch)
            return "uncertain"
        # Recheck persisted ownership and admission outside the write transaction.
        with closing(sqlite3.connect(database,timeout=2)) as db:
            db.execute("BEGIN")
            if not owns(db,role,dispatch,token):
                return "uncertain"
        if admit(dict(target),dispatch) is not True or not eligible(final,clock()):
            mark_uncertain(database,role,dispatch)
            return "uncertain"
        outcome="uncertain"
        samples=None
        if start(dict(target),dispatch) is True:
            after=evidence()
            finished=clock()
            members=classify(targets,after["plain"],after["encrypted"],after["services"],now=finished)["members"]
            def post_fresh(name):
                p=after["plain"][name]["transport_source_times"]
                e=after["encrypted"][name]["protocols"]
                stamps=[p["udp"],p["tcp"],e["doh"]["observed"],e["dot"]["observed"],after["services"][name]["observed"]]
                return all(type(t) in (int,float) and math.isfinite(t) and started<t<=finished for t in stamps)
            if all(members[name]["state"]=="HEALTHY" and members[name]["process"]=="running" and post_fresh(name) for name in (role,peer)):
                if strict:
                    samples=collect_verification(deepcopy(targets),started)
                outcome="verified_reserved"
        with closing(sqlite3.connect(database,timeout=2)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            if not owns(db,role,dispatch,token):
                raise ValueError("Fence ownership lost")
            if outcome=="verified_reserved" and strict:
                if not record(db,role,dispatch,token,targets,approved,samples,started=started,now=clock()):
                    outcome="uncertain"
            if db.execute("UPDATE dns_recovery_attempts SET state=? WHERE dispatch=? AND role=? AND state='executing'",(outcome,dispatch,role)).rowcount!=1:
                raise ValueError("Attempt changed")
        if outcome=="uncertain":
            mark_uncertain(database,role,dispatch)
        return outcome
    except Exception:
        if claimed:
            mark_uncertain(database,role,dispatch)
            return "uncertain"
        return "blocked"
