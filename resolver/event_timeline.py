"""Unified infrastructure event timeline over existing durable stores."""
import json
import sqlite3
import time
from contextlib import closing

def event_timeline(database,since,until=None,limit=200):
    until=time.time() if until is None else until
    if type(since) not in (int,float) or type(until) not in (int,float) or since>until:
        raise ValueError("Invalid timeline window")
    if type(limit) is not int or not 1<=limit<=500:
        raise ValueError("Invalid timeline limit")
    events=[]
    with closing(sqlite3.connect(database)) as db:
        tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if "resolver_journal" in tables:
            for incident,ts,phase in db.execute("SELECT incident,ts,phase FROM resolver_journal WHERE ts BETWEEN ? AND ? ORDER BY ts DESC LIMIT ?",(since,until,limit)).fetchall():
                events.append({"ts":ts,"kind":"incident_phase","incident":incident,"phase":phase,"uncertainty_seconds":0,"authority":"none"})
        if "config_drift_events" in tables:
            for device,ts in db.execute("SELECT device,first_observed FROM config_drift_events WHERE changed=1 AND first_observed BETWEEN ? AND ? ORDER BY first_observed DESC LIMIT ?",(since,until,min(50,limit))).fetchall():
                events.append({"ts":ts,"kind":"configuration_change","device":device,"uncertainty_seconds":5,"authority":"none"})
        if "topology_change_events" in tables:
            for device,ts in db.execute("SELECT device,observed FROM topology_change_events WHERE observed BETWEEN ? AND ? ORDER BY observed DESC LIMIT ?",(since,until,min(50,limit))).fetchall():
                events.append({"ts":ts,"kind":"topology_change","device":device,"uncertainty_seconds":5,"authority":"none"})
        if "ai_decision_ledger" in tables:
            for incident,stage,ts in db.execute("SELECT incident,stage,observed FROM ai_decision_ledger WHERE observed BETWEEN ? AND ? ORDER BY observed DESC LIMIT ?",(since,until,min(50,limit))).fetchall():
                events.append({"ts":ts,"kind":"ai_decision","incident":incident,"stage":stage,"uncertainty_seconds":0,"authority":"none"})
        if "agent_messages" in tables:
            for incident,kind,ts in db.execute("SELECT incident,kind,observed FROM agent_messages WHERE observed BETWEEN ? AND ? ORDER BY observed DESC LIMIT ?",(since,until,min(50,limit))).fetchall():
                events.append({"ts":ts,"kind":"agent_"+kind,"incident":incident,"uncertainty_seconds":0,"authority":"none"})
        if "jira_sync_events" in tables:
            try:
                for row in db.execute("SELECT incident,observed FROM jira_sync_events WHERE observed BETWEEN ? AND ? ORDER BY observed DESC LIMIT ?",(since,until,min(50,limit))).fetchall():
                    events.append({"ts":row[1],"kind":"jira_activity","incident":row[0],"uncertainty_seconds":30,"authority":"none"})
            except sqlite3.Error:
                pass
    events.sort(key=lambda e:(-e["ts"],e["kind"]))
    return {"events":events[:limit],"since":since,"until":until,"authority":"none"}
