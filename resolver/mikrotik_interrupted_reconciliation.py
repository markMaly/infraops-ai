"""Read-only assessment of interrupted physical claims, never release or replay.

The legacy ledger lacks immutable endpoint/object identity. Observations are
diagnostic claims, not proof of dispatch completion or authority to write.
"""
import math
import re
import sqlite3
import time
from contextlib import closing
from pathlib import Path

TABLES={"poe":"poe_execution_claims","port":"port_execution_claims"}


def assess(database, kind, dispatch, *, observe, clock=time.time):
    result={"status":"UNVERIFIED","quarantine_retained":True,
            "write_authorized":False,"replay_authorized":False,
            "identity_proven":False}
    if kind not in TABLES or not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch):
        return result
    try:
        path=Path(database).absolute()
        if path.resolve()!=path or not path.is_file():
            return result
        table=TABLES[kind]
        def read_claim():
            with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=1)) as db:
                db.execute("PRAGMA query_only=ON")
                return db.execute("SELECT device,port,created,state FROM "+table+" WHERE dispatch=? LIMIT 2",(dispatch,)).fetchall()
        rows=read_claim()
        if len(rows)!=1:
            return result
        device,port,created,state=rows[0]
        if state in ("verified","blocked"):
            result["status"]="TERMINAL_CLAIM"
            return result
        if not all(isinstance(v,str) and re.fullmatch(r"[A-Za-z0-9_.-]{1,64}",v) for v in (device,port)):
            return result
        if type(created) not in (int,float) or not math.isfinite(created) or created<0:
            return result
        now=clock()
        if type(now) not in (int,float) or not math.isfinite(now) or created>now:
            return result
        probe_started=now
        observation=observe(kind,device,port)
        now=clock()
        if not isinstance(observation,dict) or type(now) not in (int,float) or not math.isfinite(now) or now<probe_started or now-probe_started>30:
            return result
        stamp=observation.get("observed")
        if type(stamp) not in (int,float) or not math.isfinite(stamp) or not created<stamp<=now or now-stamp>30 or stamp<probe_started-5:
            return result
        if observation.get("device")!=device or observation.get("port")!=port:
            return result
        if read_claim()!=rows:
            result["status"]="CLAIM_CHANGED"
            return result
        disabled=observation.get("disabled")
        if type(disabled) is not bool:
            return result
        if kind=="poe":
            mode=observation.get("poe_out")
            if mode not in ("off","auto-on","forced-on"):
                return result
            if disabled or mode=="off":
                result["status"]="PORT_OR_POWER_OFF"
            elif mode!="auto-on":
                result["status"]="UNEXPECTED_CONFIGURATION"
            elif observation.get("application_healthy") is True:
                result["status"]="OBSERVED_HEALTHY"
            else:
                result["status"]="ENDPOINT_UNVERIFIED"
        elif disabled:
            result["status"]="PORT_OR_POWER_OFF"
        elif observation.get("running") is True and observation.get("application_healthy") is True:
            result["status"]="OBSERVED_HEALTHY"
        else:
            result["status"]="ENDPOINT_UNVERIFIED"
    except Exception:
        result["status"]="UNVERIFIED"
    return result
