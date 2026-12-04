"""Compare live route projection against independently observed WAN health."""
import re
import sqlite3
import time
from contextlib import closing

def wan_route_bindings(entries):
    if not isinstance(entries,list) or len(entries)>8:
        raise ValueError("Invalid route bindings")
    result={}
    for e in entries:
        if not isinstance(e,dict) or set(e)!={"instance","device","profile","client_probe"} or not all(isinstance(v,str) and re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",v) for v in e.values()) or e["instance"] in result:
            raise ValueError("Invalid route binding")
        result[e["instance"]]=dict(e)
    return result

def route_observation_valid(binding,state):
    if not isinstance(state,dict) or state.get("status")!="observed" or state.get("device")!=binding["device"] or state.get("profile")!=binding["profile"]:
        return False
    for key in ("primary","backup"):
        r=state.get(key)
        if not isinstance(r,dict) or type(r.get("active")) is not bool or type(r.get("disabled")) is not bool or type(r.get("distance")) is not int or not 0<=r["distance"]<=255 or (r["active"] and r["disabled"]):
            return False
    s=state.get("scheduler")
    return isinstance(s,dict) and type(s.get("disabled")) is bool and type(s.get("run_count")) is int and s["run_count"]>=0

def wan_route_diagnosis(binding,wan,state,client):
    base={"authority":"none","automatic_write":False,"status":"unknown","recommendation":"collect_evidence"}
    if not route_observation_valid(binding,state):
        return base
    p,b,s=state["primary"],state["backup"],state["scheduler"]
    base.update(primary_active=p["active"],backup_active=b["active"],primary_disabled=p["disabled"],backup_disabled=b["disabled"],primary_distance=p["distance"],backup_distance=b["distance"],scheduler_disabled=s["disabled"],scheduler_run_count=s["run_count"],client_status=client.get("status","unknown"))
    if wan.get("status")=="lan_or_management_unverified":
        return {**base,"status":"management_unverified"}
    if s["disabled"]:
        return {**base,"status":"scheduler_disabled","recommendation":"review_intended_scheduler_state"}
    if wan.get("status")=="primary_path_failed_backup_observed_healthy":
        if b["active"] and not p["active"] and client.get("status")=="healthy":
            return {**base,"status":"backup_route_and_client_health_observed","recommendation":"observe_existing_failover"}
        if p["active"] and not b["active"] and client.get("status")=="unhealthy" and not b["disabled"]:
            return {**base,"status":"suspected_failover_mismatch","recommendation":"review_existing_multiwan_controller"}
        if b["disabled"]:
            return {**base,"status":"backup_route_disabled","recommendation":"review_intended_backup_state"}
    if p["active"] and b["active"]:
        return {**base,"status":"multiple_active_routes","recommendation":"inspect_policy_routing_and_ecmp"}
    if not p["active"] and not b["active"]:
        return {**base,"status":"no_enrolled_active_route","recommendation":"inspect_other_routes_and_gateway"}
    return {**base,"status":"route_state_observed","recommendation":"compare_client_routing_policy"}

def scheduler_progress(database,binding,observation,now=None):
    """Two separated reads can establish progress, never prove script correctness."""
    now=time.time() if now is None else now
    if not route_observation_valid(binding,observation):
        return "unknown"
    s=observation["scheduler"]
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS wan_scheduler_observation(device TEXT,profile TEXT,observed REAL,run_count INTEGER,PRIMARY KEY(device,profile))")
        old=db.execute("SELECT observed,run_count FROM wan_scheduler_observation WHERE device=? AND profile=?",(binding["device"],binding["profile"])).fetchone()
        if old and now<=old[0]:
            return "unknown"
        db.execute("INSERT OR REPLACE INTO wan_scheduler_observation VALUES (?,?,?,?)",(binding["device"],binding["profile"],now,s["run_count"]))
    if s["disabled"]:
        return "disabled"
    if not old or not 30<=now-old[0]<=600 or s["run_count"]<old[1]:
        return "unknown"
    return "advanced" if s["run_count"]>old[1] else "not_advanced"
