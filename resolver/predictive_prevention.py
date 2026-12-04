"""Persistent early warnings from independently timestamped health gauges.

Predictions are risk indicators, not forecasts of incident probabilities.
Missing data never clears an open risk. No write operation is exposed.
"""
import json
import math
import sqlite3
import time
from contextlib import closing
from .metric_correlation import metric_correlation_enrollment,correlation_metric_read,CORRELATION_METRICS

def prevention_trend(points,threshold,delta):
    """Conservative short-horizon threshold estimate, not time to incident.
    Require positive slopes across three independent time segments and reject
    noisy or plateaued series. Units are the underlying gauge units per minute.
    """
    from statistics import median
    if len(points)<16 or points[-1][0]-points[0][0]<900:
        return {"trend_status":"insufficient_evidence","threshold_eta_seconds":None}
    if any(b[0]-a[0]>120 for a,b in zip(points,points[1:])):
        return {"trend_status":"insufficient_evidence","threshold_eta_seconds":None}
    start,end=points[0][0],points[-1][0]
    span=end-start
    groups=[[p for p in points if min(2,int(3*(p[0]-start)/span))==i] for i in range(3)]
    if any(len(g)<4 for g in groups):
        return {"trend_status":"insufficient_evidence","threshold_eta_seconds":None}
    centers=[(median(t for t,v in g),median(v for t,v in g)) for g in groups]
    slopes=[(b[1]-a[1])/(b[0]-a[0]) for a,b in zip(centers,centers[1:])]
    if slopes[0]<=0 or slopes[1]<=0 or min(slopes)<max(slopes)*.5 or centers[-1][1]-centers[0][1]<delta:
        return {"trend_status":"not_consistently_rising","threshold_eta_seconds":None}
    slope=median(slopes)
    residuals=[abs(v-(centers[1][1]+slope*(t-centers[1][0]))) for t,v in points]
    if median(residuals)>delta/4 or sum(r<=delta/2 for r in residuals)/len(residuals)<.8:
        return {"trend_status":"noisy","threshold_eta_seconds":None}
    latest=median(v for _,v in points[-3:])
    result={"trend_status":"consistent_rise","slope_per_minute":round(slope*60,4),"threshold_eta_seconds":None}
    if latest>=threshold:
        return {**result,"trend_status":"threshold_already_reached"}
    eta=(threshold-latest)/slope
    # Do not extrapolate further than the measured time span or claim a failure time.
    if 0<eta<=span:
        result["threshold_eta_seconds"]=int(math.ceil(eta/60)*60)
    return result

def prevention_projection(kind,samples,now):
    if kind not in CORRELATION_METRICS:
        raise ValueError("Unknown prevention metric")
    _,low,high,threshold,delta,_=CORRELATION_METRICS[kind]
    base={"category":kind,"status":"unknown","authority":"none"}
    if not isinstance(samples,list) or len(samples)>81:
        return base
    points={}
    for row in samples:
        if not isinstance(row,(tuple,list)) or len(row)!=3:
            return base
        evaluated,scrape,value=row
        if not all(type(v) in (float,int) and math.isfinite(v) for v in row) or not low<=value<=high or not 0<=evaluated-scrape<=60 or not now-1800<=scrape<=evaluated<=now:
            continue
        if scrape in points and points[scrape]!=value:
            return base
        points[scrape]=value
    ordered=sorted(points.items())
    older=[(t,v) for t,v in ordered if t<now-600]
    recent=[(t,v) for t,v in ordered if t>=now-600]
    def covered(rows,count,span):
        return len(rows)>=count and rows[-1][0]-rows[0][0]>=span and all(b[0]-a[0]<=120 for a,b in zip(rows,rows[1:]))
    if not covered(older,8,300) or not covered(recent,8,300) or now-recent[-1][0]>60:
        return base
    from statistics import median
    baseline=median(v for _,v in older)
    current=median(v for _,v in recent)
    # A sustained threshold crossing is a risk even when the baseline was already high.
    # A below-threshold rise is a warning, not a projected time to failure.
    warning=max(low,threshold-delta/2)
    if sum(v>=threshold for _,v in recent)/len(recent)>=.75:
        status="sustained_pressure"
    elif current>=warning and current-baseline>=delta and sum(v>=warning for _,v in recent)/len(recent)>=.75:
        status="rising_pressure"
    elif all(v<warning for _,v in recent):
        status="observed_normal"
    else:
        status="uncertain"
    return {**base,"status":status,"sample_time":recent[-1][0],"evidence_start":ordered[0][0],"evidence_end":ordered[-1][0],"baseline_median":round(baseline,2),"current_median":round(current,2),"threshold":threshold,**prevention_trend(ordered,threshold,delta)}

def prevention_long_term(db,device,kind,now):
    """Advisory 24-hour and seven-day trends from completed hourly buckets."""
    from statistics import median
    _,low,high,threshold,delta,_=CORRELATION_METRICS[kind]
    boundary=int(now//3600)*3600
    rows=db.execute("SELECT bucket,value FROM prevention_history WHERE device=? AND category=? AND bucket>=? AND bucket<? ORDER BY bucket",(device,kind,boundary-7*86400,boundary)).fetchall()
    hours={}
    for bucket,value in rows:
        if type(value) in (float,int) and math.isfinite(value) and low<=value<=high:
            hours.setdefault(bucket//3600*3600,[]).append(value)
    points=[(hour+1800,median(values)) for hour,values in sorted(hours.items()) if len(values)>=9]
    output={}
    for name,duration in (("24h",86400),("7d",7*86400)):
        series=[p for p in points if p[0]>=boundary-duration]
        expected=duration//3600
        base={"status":"insufficient_evidence","covered_hours":len(series),"expected_hours":expected,"threshold_eta_seconds":None,"authority":"none"}
        if len(series)<math.ceil(expected*.9) or series[0][0]>boundary-duration+5400 or series[-1][0]<boundary-5400 or any(b[0]-a[0]>7200 for a,b in zip(series,series[1:])):
            output[name]=base
            continue
        groups=[[p for p in series if min(2,int(3*(p[0]-(boundary-duration))/duration))==i] for i in range(3)]
        if any(len(g)<4 for g in groups):
            output[name]=base
            continue
        centers=[(median(t for t,v in g),median(v for t,v in g)) for g in groups]
        slopes=[(b[1]-a[1])/(b[0]-a[0]) for a,b in zip(centers,centers[1:])]
        slope=median(slopes)
        residual=[abs(v-(centers[1][1]+slope*(t-centers[1][0]))) for t,v in series]
        latest=median(v for t,v in series[-3:])
        if min(slopes)<=0 or min(slopes)<max(slopes)*.5 or centers[-1][1]-centers[0][1]<delta:
            output[name]={**base,"status":"not_consistently_rising"}
            continue
        if median(residual)>delta/4 or sum(r<=delta/2 for r in residual)/len(residual)<.8:
            output[name]={**base,"status":"noisy"}
            continue
        eta=(threshold-latest)/slope-(now-median(t for t,v in series[-3:]))
        estimate=int(math.ceil(eta/3600)*3600) if eta>0 else None
        output[name]={**base,"status":"threshold_already_reached" if latest>=threshold else "consistent_rise","slope_per_hour":round(slope*3600,4),"threshold_eta_seconds":estimate if estimate is not None and estimate<=duration else None}
    return output


PREDICTION_HORIZONS={"30m":1800,"24h":86400,"7d":604800}

def prevention_record_intervention(db,device,kind,dispatch,now):
    """Durable pre-dispatch marker: a possible intervention, not proof of success."""
    import re
    if not isinstance(device,str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",device) or kind not in CORRELATION_METRICS or not isinstance(dispatch,str) or not re.fullmatch(r"[a-f0-9]{64}",dispatch) or type(now) not in (int,float) or not math.isfinite(now):
        raise ValueError("Invalid intervention identity")
    prevention_schema(db)
    db.execute("INSERT OR IGNORE INTO prevention_interventions VALUES (?,?,?,?)",(device,kind,dispatch,now))
    if db.execute("SELECT device,category FROM prevention_interventions WHERE dispatch=?",(dispatch,)).fetchone()!=(device,kind):
        raise ValueError("Intervention identity conflict")
    db.execute("UPDATE prevention_forecasts SET verdict='intervened',settled=? WHERE device=? AND category=? AND verdict='pending' AND issued<=? AND due>=?",(now,device,kind,now,now))
    db.execute("DELETE FROM prevention_crossing_state WHERE device=? AND category=?",(device,kind))

def prevention_record_external_intervention(db,device,kind,event_id,observed,now):
    """Trusted local operator evidence only; retrospective censoring, not repair proof."""
    import hashlib
    import re
    if not isinstance(event_id,str) or not re.fullmatch(r"[A-Za-z0-9_.:/-]{1,128}",event_id) or not all(type(v) in (int,float) and math.isfinite(v) for v in (observed,now)) or not 0<=now-observed<=30*86400:
        raise ValueError("Invalid external intervention")
    prevention_schema(db)
    dispatch=hashlib.sha256(json.dumps(["external-v1",device,kind,event_id],separators=(",",":")).encode()).hexdigest()
    prior=db.execute("SELECT observed FROM prevention_interventions WHERE dispatch=?",(dispatch,)).fetchone()
    if prior:
        if prior!=(observed,):
            raise ValueError("External intervention timestamp conflict")
        return False
    prevention_record_intervention(db,device,kind,dispatch,observed)
    db.execute("INSERT INTO prevention_external_interventions VALUES (?,?,?,?,?,?)",(dispatch,device,kind,event_id,observed,now))
    # A late report can invalidate an already scored forecast. Do not censor
    # a hit if its actual crossing preceded the intervention.
    db.execute("""UPDATE prevention_forecasts SET verdict='intervened',settled=?
      WHERE device=? AND category=? AND issued<=? AND due>=?
      AND verdict IN ('hit','miss','unknown','pending') AND (crossed IS NULL OR crossed>=?)""",(now,device,kind,observed,observed,observed))
    for horizon,maximum in PREDICTION_HORIZONS.items():
        db.execute("""UPDATE prevention_crossings SET verdict='intervened'
          WHERE device=? AND category=? AND horizon=? AND crossed BETWEEN ? AND ?""",(device,kind,horizon,observed,observed+maximum))
    # Do not let pre-intervention confirmation windows authorize prevention.
    db.execute("DELETE FROM prevention_state WHERE device=? AND category=?",(device,kind))
    return True


def prevention_crossing_update(db,device,kind,result,now):
    """Count observed below-to-above transitions once per threshold episode.
    Require continuous monitoring over each horizon before declaring a miss.
    """
    threshold=CORRELATION_METRICS[kind][3]
    stamp,value=result.get("sample_time"),result.get("current_median")
    old=db.execute("SELECT sample,above,coverage_start,threshold FROM prevention_crossing_state WHERE device=? AND category=?",(device,kind)).fetchone()
    if not all(type(v) in (float,int) and math.isfinite(v) for v in (stamp,value)) or not 0<=now-stamp<=60:
        db.execute("DELETE FROM prevention_crossing_state WHERE device=? AND category=?",(device,kind))
        return
    if old and stamp<=old[0]:
        return
    above=int(value>=threshold)
    continuous=bool(old and old[3]==threshold and 0<stamp-old[0]<=600)
    coverage=old[2] if continuous else stamp
    # An already-high first observation or a gap is censored, not a missed forecast.
    if above and (not continuous or old[1]==0):
        for horizon,maximum in PREDICTION_HORIZONS.items():
            predicted=continuous and db.execute("""SELECT 1 FROM prevention_forecasts WHERE device=? AND category=? AND horizon=? AND threshold=? AND issued>=? AND issued+600<=? AND due>=? AND (verdict='pending' OR (verdict='hit' AND crossed=?)) LIMIT 1""",(device,kind,horizon,threshold,stamp-maximum,stamp,stamp,stamp)).fetchone()
            intervened=db.execute("SELECT 1 FROM prevention_interventions WHERE device=? AND category=? AND observed BETWEEN ? AND ? LIMIT 1",(device,kind,stamp-maximum,stamp)).fetchone()
            verdict="intervened" if intervened else "predicted" if predicted else "false_negative" if continuous and coverage<=stamp-maximum else "unknown"
            db.execute("INSERT OR IGNORE INTO prevention_crossings VALUES (?,?,?,?,?,?,?)",(device,kind,horizon,stamp,threshold,verdict,coverage))
    db.execute("INSERT OR REPLACE INTO prevention_crossing_state VALUES (?,?,?,?,?,?)",(device,kind,stamp,above,coverage,threshold))


def prevention_calibration_update(db,device,kind,result,now):
    """Score forecasts and observed threshold crossings; not incident causality.
    """
    threshold=CORRELATION_METRICS[kind][3]
    stamp=result.get("sample_time")
    value=result.get("current_median")
    fresh=all(type(v) in (float,int) and math.isfinite(v) for v in (stamp,value)) and 0<=now-stamp<=60
    # A threshold change censors outstanding forecasts rather than scoring
    # their original prediction against the replacement threshold.
    db.execute("UPDATE prevention_forecasts SET verdict='unknown',settled=? WHERE device=? AND category=? AND verdict='pending' AND (threshold IS NULL OR threshold<>?)",(now,device,kind,threshold))
    pending=db.execute("SELECT horizon,issued,due,last_sample,max_gap,observations FROM prevention_forecasts WHERE device=? AND category=? AND verdict='pending' AND threshold=?",(device,kind,threshold)).fetchall()
    for horizon,issued,due,last_sample,max_gap,count in pending:
        if db.execute("SELECT 1 FROM prevention_interventions WHERE device=? AND category=? AND observed BETWEEN ? AND ? LIMIT 1",(device,kind,issued,min(now,due))).fetchone():
            db.execute("UPDATE prevention_forecasts SET verdict='intervened',settled=? WHERE device=? AND category=? AND horizon=? AND issued=?",(now,device,kind,horizon,issued))
            continue
        if fresh and issued+600<=stamp<=due and stamp>last_sample:
            gap=max(max_gap,stamp-last_sample)
            verdict="hit" if value>=threshold else "pending"
            db.execute("UPDATE prevention_forecasts SET last_sample=?,max_gap=?,observations=?,verdict=?,settled=?,crossed=? WHERE device=? AND category=? AND horizon=? AND issued=?",(stamp,gap,count+1,verdict,now if verdict=="hit" else None,stamp if verdict=="hit" else None,device,kind,horizon,issued))
            last_sample,max_gap,count=stamp,gap,count+1
            if verdict=="hit":
                continue
        if now>=due+60:
            # Missing coverage is censored, not a false forecast.
            complete=count>=max(1,math.floor((due-issued-600)/300)) and max(max_gap,due-last_sample)<=960 and due-last_sample<=360
            db.execute("UPDATE prevention_forecasts SET verdict=?,settled=? WHERE device=? AND category=? AND horizon=? AND issued=? AND verdict='pending'",("miss" if complete else "unknown",now,device,kind,horizon,issued))
    prevention_crossing_update(db,device,kind,result,now)
    if not fresh or value>=threshold:
        return
    candidates={"30m":{"status":result.get("trend_status"),"threshold_eta_seconds":result.get("threshold_eta_seconds")},**result.get("long_term",{})}
    for horizon,maximum in PREDICTION_HORIZONS.items():
        forecast=candidates.get(horizon,{})
        eta=forecast.get("threshold_eta_seconds")
        if forecast.get("status")!="consistent_rise" or type(eta) is not int or not 900<=eta<=maximum:
            continue
        if db.execute("SELECT 1 FROM prevention_interventions WHERE device=? AND category=? AND observed BETWEEN ? AND ? LIMIT 1",(device,kind,now-maximum,now)).fetchone():
            continue
        if db.execute("SELECT 1 FROM prevention_forecasts WHERE device=? AND category=? AND horizon=? AND threshold=? AND (verdict='pending' OR issued>?)",(device,kind,horizon,threshold,now-maximum)).fetchone():
            continue
        db.execute("INSERT OR IGNORE INTO prevention_forecasts VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",(device,kind,horizon,now,now+eta,stamp,0,0,"pending",None,None,threshold))

def prevention_calibration_snapshot(db,device,kind,now):
    output={}
    for horizon in PREDICTION_HORIZONS:
        rows=db.execute("SELECT verdict,COUNT(*),AVG(CASE WHEN verdict='hit' THEN due-crossed END) FROM prevention_forecasts WHERE device=? AND category=? AND horizon=? AND threshold=? AND issued BETWEEN ? AND ? GROUP BY verdict",(device,kind,horizon,CORRELATION_METRICS[kind][3],now-30*86400,now)).fetchall()
        counts=dict.fromkeys(("hit","miss","unknown","pending","intervened"),0)
        lead=None
        for verdict,count,avg in rows:
            if verdict in counts:
                counts[verdict]=count
            if verdict=="hit":
                lead=round(avg,1) if avg is not None else None
        total=counts["hit"]+counts["miss"]
        crossings=dict.fromkeys(("predicted","false_negative","unknown","intervened"),0)
        for verdict,count in db.execute("SELECT verdict,COUNT(*) FROM prevention_crossings WHERE device=? AND category=? AND horizon=? AND threshold=? AND crossed BETWEEN ? AND ? GROUP BY verdict",(device,kind,horizon,CORRELATION_METRICS[kind][3],now-30*86400,now)):
            if verdict in crossings:
                crossings[verdict]=count
        evaluable=crossings["predicted"]+crossings["false_negative"]
        output[horizon]={**counts,"threshold":CORRELATION_METRICS[kind][3],"evaluated":total,"precision":round(counts["hit"]/total,3) if total else None,"mean_early_crossing_seconds":lead,"crossings":crossings,"recall":round(crossings["predicted"]/evaluable,3) if evaluable else None,"recall_evaluated":evaluable,"authority":"none"}
    return output


def prevention_schema(db):
    db.execute("CREATE TABLE IF NOT EXISTS prevention_external_interventions(dispatch TEXT PRIMARY KEY,device TEXT,category TEXT,event_id TEXT,observed REAL,recorded REAL)")
    db.execute("CREATE TABLE IF NOT EXISTS prevention_interventions(device TEXT,category TEXT,dispatch TEXT PRIMARY KEY,observed REAL NOT NULL)")
    db.execute("CREATE INDEX IF NOT EXISTS idx_prevention_interventions_series ON prevention_interventions(device,category,observed)")
    db.execute("CREATE TABLE IF NOT EXISTS prevention_crossing_state(device TEXT,category TEXT,sample REAL,above INTEGER,coverage_start REAL,threshold REAL,PRIMARY KEY(device,category))")
    db.execute("CREATE TABLE IF NOT EXISTS prevention_crossings(device TEXT,category TEXT,horizon TEXT,crossed REAL,threshold REAL,verdict TEXT,coverage_start REAL,PRIMARY KEY(device,category,horizon,crossed))")
    db.execute("CREATE TABLE IF NOT EXISTS prevention_forecasts(device TEXT,category TEXT,horizon TEXT,issued REAL,due REAL,last_sample REAL,max_gap REAL,observations INTEGER,verdict TEXT,settled REAL,crossed REAL,threshold REAL,PRIMARY KEY(device,category,horizon,issued))")
    db.execute("CREATE TABLE IF NOT EXISTS prevention_history(device TEXT,category TEXT,bucket INTEGER,value REAL,PRIMARY KEY(device,category,bucket))")
    db.execute("CREATE TABLE IF NOT EXISTS prevention_state(device TEXT,category TEXT,observed REAL,sample REAL,status TEXT,streak INTEGER,result TEXT,PRIMARY KEY(device,category))")

def prevention_collect(database,enrollment,now=None,reader=correlation_metric_read):
    now=time.time() if now is None else now
    specs=metric_correlation_enrollment(enrollment)
    targets={(s["device"],k) for s in specs.values() for k in s["metrics"]}
    if len(targets)>24:
        raise ValueError("Prevention enrollment exceeds 24 series")
    with closing(sqlite3.connect(database)) as db,db:
        prevention_schema(db)
    for device,kind in sorted(targets):
        try:
            result=prevention_projection(kind,reader(device,kind,now-1800,now),now)
        except Exception:
            result={"category":kind,"status":"unknown","authority":"none"}
        with closing(sqlite3.connect(database)) as db,db:
            db.execute("BEGIN IMMEDIATE")
            old=db.execute("SELECT observed,sample,status,streak,result FROM prevention_state WHERE device=? AND category=?",(device,kind)).fetchone()
            if old and now<=old[0]:
                continue
            stamp=result.get("sample_time")
            status=result["status"]
            streak=0
            if stamp is not None and status in ("sustained_pressure","rising_pressure","observed_normal"):
                if old and old[1] is not None and stamp<=old[1]:
                    # Re-evaluating the same scrape must not create another confirmation.
                    continue
                # Count disjoint full evidence windows, not successive overlapping
                # evaluations. Persist the last counted boundary across worker restarts.
                streak=1
                counted_end=result["evidence_end"]
                if old and old[2]==status and old[3]>0:
                    previous=json.loads(old[4])
                    boundary=previous.get("confirmation_window_end")
                    if previous.get("threshold")==result["threshold"] and type(boundary) in (int,float) and math.isfinite(boundary) and old[1] is not None and 0<=stamp-old[1]<=900:
                        if result["evidence_start"]>boundary:
                            streak=old[3]+1
                        else:
                            streak=old[3]
                            counted_end=boundary
                result["confirmation_window_end"]=counted_end
                result["confirmation_window_version"]=2
            if stamp is not None and type(result.get("current_median")) in (int,float) and 0<=now-stamp<=60:
                db.execute("INSERT OR IGNORE INTO prevention_history VALUES (?,?,?,?)",(device,kind,int(stamp//300)*300,result["current_median"]))
            result["long_term"]=prevention_long_term(db,device,kind,now)
            prevention_calibration_update(db,device,kind,result,now)
            db.execute("INSERT OR REPLACE INTO prevention_state VALUES (?,?,?,?,?,?,?)",(device,kind,now,stamp,status,streak,json.dumps(result)))
    with closing(sqlite3.connect(database)) as db,db:
        db.execute("DELETE FROM prevention_forecasts WHERE issued<?",(now-30*86400,))
        db.execute("DELETE FROM prevention_crossings WHERE crossed<?",(now-30*86400,))
        db.execute("DELETE FROM prevention_interventions WHERE observed<?",(now-37*86400,))
        db.execute("DELETE FROM prevention_external_interventions WHERE observed<?",(now-37*86400,))
        for device,kind in db.execute("SELECT device,category FROM prevention_crossing_state").fetchall():
            if (device,kind) not in targets:
                db.execute("DELETE FROM prevention_crossing_state WHERE device=? AND category=?",(device,kind))
        for device,kind in db.execute("SELECT DISTINCT device,category FROM prevention_forecasts WHERE verdict='pending'").fetchall():
            if (device,kind) not in targets:
                db.execute("UPDATE prevention_forecasts SET verdict='unknown',settled=? WHERE device=? AND category=? AND verdict='pending'",(now,device,kind))
        db.execute("DELETE FROM prevention_history WHERE bucket<?",(int(now//3600)*3600-7*86400,))
        for device,kind in db.execute("SELECT DISTINCT device,category FROM prevention_history").fetchall():
            if (device,kind) not in targets:
                db.execute("DELETE FROM prevention_history WHERE device=? AND category=?",(device,kind))
        for device,kind in db.execute("SELECT device,category FROM prevention_state").fetchall():
            if (device,kind) not in targets:
                db.execute("DELETE FROM prevention_state WHERE device=? AND category=? AND observed<=?",(device,kind,now))

def prevention_snapshot(database,now=None):
    now=time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db,db:
        prevention_schema(db)
        rows=db.execute("SELECT device,category,observed,sample,status,streak,result FROM prevention_state ORDER BY device,category LIMIT 24").fetchall()
        calibration={(r[0],r[1]):prevention_calibration_snapshot(db,r[0],r[1],now) for r in rows}
    result=[]
    for device,category,observed,sample,status,streak,raw in rows:
        stored=json.loads(raw)
        fresh=sample is not None and category in CORRELATION_METRICS and stored.get("threshold")==CORRELATION_METRICS[category][3] and 0<=now-sample<=900 and 0<=now-observed<=900
        value=stored if fresh else {"status":"stale","authority":"none"}
        result.append({**value,"device":device,"category":category,"observed":observed,"sample_time":sample if fresh else None,"confirmations":streak if fresh else 0,"calibration":calibration[(device,category)],"authority":"none"})
    return result

def prevention_maintenance_signals(database,now):
    output=[]
    risks={"sustained_pressure":("high","investigate_sustained_resource_pressure"),"rising_pressure":("medium","investigate_rising_resource_pressure")}
    for row in prevention_snapshot(database,now):
        status=row["status"]
        if row["confirmations"]<2 or status not in (*risks,"observed_normal"):
            continue
        output.append({"source":"prediction","target":row["device"]+":"+row["category"],"status":status,"observed":row["sample_time"],"risk":risks.get(status)})
    return output

def predictive_prevention_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_PREDICTIVE_PREVENTION_ENABLED")=="1":
                prevention_collect(DB,json.loads(os.environ.get("INFRAOPS_PREDICTIVE_PREVENTION_ENROLLMENT","{}")))
        except Exception as exc:
            print("Predictive prevention:",type(exc).__name__,flush=True)
        time.sleep(300)
