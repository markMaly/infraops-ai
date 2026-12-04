"""Conservative controller recovery recommendation and durable observations.

Restoring a scheduler may execute a privileged routing script. A disabled
scheduler alone is never permission to enable it. No device writes here.
"""
import re
import sqlite3
import time
from contextlib import closing

def controller_enrollment(entries):
    if not isinstance(entries,list) or len(entries)>8:
        raise ValueError("Invalid controller enrollment")
    result={}
    for e in entries:
        if not isinstance(e,dict) or set(e)!={"instance","device","profile","expected_enabled","interval_seconds"}:
            raise ValueError("Invalid controller profile")
        if not all(isinstance(e[k],str) and re.fullmatch(r"[A-Za-z0-9_.:-]{1,64}",e[k]) for k in ("instance","device","profile")) or e["instance"] in result or type(e["expected_enabled"]) is not bool or type(e["interval_seconds"]) is not int or not 5<=e["interval_seconds"]<=600:
            raise ValueError("Invalid controller binding")
        result[e["instance"]]=dict(e)
    return result

def controller_observe(database,enrollment,binding,wan,route,now=None):
    now=time.time() if now is None else now
    base={"authority":"none","automatic_write":False,"status":"unknown","recommendation":"collect_evidence"}
    if not isinstance(enrollment,dict) or not isinstance(binding,dict) or any(enrollment.get(k)!=binding.get(k) for k in ("device","profile","instance")) or not isinstance(wan,dict) or not isinstance(route,dict):
        return base
    if enrollment["expected_enabled"] is not True:
        return {**base,"status":"intentionally_inactive","recommendation":"no_change"}
    disabled=route.get("scheduler_disabled")
    count=route.get("scheduler_run_count")
    if type(disabled) is not bool or type(count) is not int or count<0:
        return base
    interval=enrollment["interval_seconds"]
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS wan_controller_state(device TEXT,profile TEXT,observed REAL,unchanged_since REAL,disabled INTEGER,run_count INTEGER,interval_seconds INTEGER,PRIMARY KEY(device,profile))")
        old=db.execute("SELECT observed,unchanged_since,disabled,run_count,interval_seconds FROM wan_controller_state WHERE device=? AND profile=?",(binding["device"],binding["profile"])).fetchone()
        if old and now<=old[0]:
            return base
        same=bool(old and now-old[0]<=max(180,interval*3) and old[2]==int(disabled) and old[3]==count and old[4]==interval)
        since=old[1] if same else now
        db.execute("INSERT OR REPLACE INTO wan_controller_state VALUES (?,?,?,?,?,?,?)",(binding["device"],binding["profile"],now,since,int(disabled),count,interval))
    result={**base,"unchanged_seconds":max(0,int(now-since)),"scheduler_disabled":disabled}
    if wan.get("lan_status")!="healthy":
        return {**result,"status":"management_unverified"}
    if route.get("client_status")!="unhealthy":
        return {**result,"status":"client_failure_unconfirmed"}
    if wan.get("status")!="primary_path_failed_backup_observed_healthy" or route.get("primary_active") is not True or route.get("backup_active") is not False or route.get("backup_disabled") is not False:
        return {**result,"status":"failover_prerequisites_unconfirmed"}
    if disabled:
        return {**result,"status":"disabled_controller_review_candidate","recommendation":"verify_maintenance_intent_and_script_revision"}
    if same and now-since>=max(60,interval*3):
        return {**result,"status":"controller_progress_stalled","recommendation":"inspect_controller_execution_and_errors"}
    return {**result,"status":"awaiting_controller_progress"}

def controller_recovery_preview(enrollment,diagnosis):
    """Fixed proposal metadata for operator review, not executable commands."""
    if diagnosis.get("status")!="disabled_controller_review_candidate" or enrollment.get("expected_enabled") is not True:
        return None
    return {"operation":"review_enable_existing_scheduler","device":enrollment["device"],"profile":enrollment["profile"],"requires":["confirm_not_in_maintenance","verify_scheduler_identity_and_script_revision","verify_out_of_band_management","verify_backup_and_client_probes","review_existing_policy"],"rollback_tested":False,"automatic_write":False,"authority":"none"}
