"""Multi-agent coordination. Agents recommend; only the authorized executor may write."""
import json
import math
import re
import sqlite3
import time
from contextlib import closing

AGENT_ROLES=frozenset(("network","dns","security","storage","monitoring","incident","change","knowledge","optimization","supervisor"))
MESSAGE_KINDS=frozenset(("evidence","recommendation","conflict","status","budget"))

AGENT_PROFILES={
    "network":{"tools":("network_link","wan_health","topology_read"),"scope":("network","wan"),"budget":{"tool_calls":8,"seconds":60}},
    "dns":{"tools":("dns_udp","dns_dot","dns_doh"),"scope":("dns",),"budget":{"tool_calls":6,"seconds":45}},
    "security":{"tools":("compliance_read","certificate_health"),"scope":("security","certificates"),"budget":{"tool_calls":6,"seconds":45}},
    "storage":{"tools":("nas_health","capacity"),"scope":("storage","nas"),"budget":{"tool_calls":6,"seconds":45}},
    "monitoring":{"tools":("application","monitoring"),"scope":("monitoring",),"budget":{"tool_calls":8,"seconds":60}},
    "incident":{"tools":("rca","similar_incidents","troubleshooting"),"scope":("incidents",),"budget":{"tool_calls":10,"seconds":90}},
    "change":{"tools":("change_impact","desired_state"),"scope":("change",),"budget":{"tool_calls":4,"seconds":30}},
    "knowledge":{"tools":("infrastructure_knowledge","retrieval"),"scope":("knowledge",),"budget":{"tool_calls":6,"seconds":45}},
    "optimization":{"tools":("capacity","cost"),"scope":("optimization",),"budget":{"tool_calls":4,"seconds":30}},
    "supervisor":{"tools":("arbitrate","review"),"scope":("all",),"budget":{"tool_calls":12,"seconds":120}},
}

def agent_profiles():
    return {name:{**spec,"writes":False,"authority":"none"} for name,spec in AGENT_PROFILES.items()}

def agent_tool_allowed(agent,tool):
    """SEC-09: least-privilege tool allowlists. Supervisor is not a universal bypass."""
    if agent not in AGENT_PROFILES or not isinstance(tool,str):
        return False
    return tool in AGENT_PROFILES[agent]["tools"]

def agent_bus_schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS agent_messages(
        seq INTEGER PRIMARY KEY,incident TEXT,generation INTEGER,sender TEXT,recipient TEXT,
        kind TEXT,payload TEXT,observed REAL)""")
    db.execute("CREATE INDEX IF NOT EXISTS agent_messages_lookup ON agent_messages(incident,generation,observed)")

def agent_publish(database,incident,generation,sender,recipient,kind,payload,now=None):
    now=time.time() if now is None else now
    if not isinstance(incident,str) or not 1<=len(incident)<=256 or type(generation) is not int or generation<1:
        raise ValueError("Invalid agent message identity")
    if sender not in AGENT_ROLES or (recipient not in AGENT_ROLES and recipient!="broadcast"):
        raise ValueError("Invalid agent role")
    if kind not in MESSAGE_KINDS or not isinstance(payload,dict):
        raise ValueError("Invalid agent message")
    if payload.get("authority") not in (None,"none"):
        raise ValueError("Agent messages cannot claim authority")
    body={**payload,"authority":"none"}
    raw=json.dumps(body,sort_keys=True,separators=(",",":"),allow_nan=False)
    if len(raw)>8000:
        raise ValueError("Agent payload too large")
    with closing(sqlite3.connect(database)) as db,db:
        agent_bus_schema(db)
        db.execute("INSERT INTO agent_messages(incident,generation,sender,recipient,kind,payload,observed) VALUES (?,?,?,?,?,?,?)",
                   (incident,generation,sender,recipient,kind,raw,now))
        db.execute("DELETE FROM agent_messages WHERE seq <= (SELECT COALESCE(MAX(seq),0)-2000 FROM agent_messages)")
    return {"status":"recorded","authority":"none"}

def agent_inbox(database,incident,generation,recipient,limit=50):
    if recipient not in AGENT_ROLES and recipient!="broadcast":
        raise ValueError("Invalid agent recipient")
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='agent_messages'").fetchone():
            return []
        rows=db.execute("""SELECT seq,sender,recipient,kind,payload,observed FROM agent_messages
            WHERE incident=? AND generation=? AND (recipient=? OR recipient='broadcast')
            ORDER BY seq DESC LIMIT ?""",(incident,generation,recipient,limit)).fetchall()
    return [{"seq":s,"sender":a,"recipient":r,"kind":k,"payload":json.loads(p),"observed":t,"authority":"none"} for s,a,r,k,p,t in rows]

def agent_budget_remaining(profile,used_calls,used_seconds):
    budget=AGENT_PROFILES.get(profile,{}).get("budget",{})
    if type(used_calls) is not int or used_calls<0 or type(used_seconds) not in (int,float) or not math.isfinite(used_seconds) or used_seconds<0:
        raise ValueError("Invalid budget usage")
    return {
        "tool_calls":max(0,budget.get("tool_calls",0)-used_calls),
        "seconds":max(0,budget.get("seconds",0)-used_seconds),
        "exhausted":used_calls>=budget.get("tool_calls",0) or used_seconds>=budget.get("seconds",0),
        "authority":"none",
    }

def collect_agent_recommendations(database,incident,generation):
    rows=agent_inbox(database,incident,generation,"supervisor",100)
    return [r for r in rows if r["kind"]=="recommendation"]
