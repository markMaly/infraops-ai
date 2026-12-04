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
    return {**base,"status":status,"sample_time":recent[-1][0],"baseline_median":round(baseline,2),"current_median":round(current,2),"threshold":threshold,**prevention_trend(ordered,threshold,delta)}

def prevention_schema(db):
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
            old=db.execute("SELECT observed,sample,status,streak FROM prevention_state WHERE device=? AND category=?",(device,kind)).fetchone()
            if old and now<=old[0]:
                continue
            stamp=result.get("sample_time")
            status=result["status"]
            streak=0
            if stamp is not None and status in ("sustained_pressure","rising_pressure","observed_normal"):
                if old and old[1] is not None and stamp<=old[1]:
                    # Re-evaluating the same scrape must not create another confirmation.
                    continue
                streak=old[3]+1 if old and old[2]==status and old[1] is not None and 240<=stamp-old[1]<=900 else 1
            db.execute("INSERT OR REPLACE INTO prevention_state VALUES (?,?,?,?,?,?,?)",(device,kind,now,stamp,status,streak,json.dumps(result)))
    with closing(sqlite3.connect(database)) as db,db:
        for device,kind in db.execute("SELECT device,category FROM prevention_state").fetchall():
            if (device,kind) not in targets:
                db.execute("DELETE FROM prevention_state WHERE device=? AND category=? AND observed<=?",(device,kind,now))

def prevention_snapshot(database,now=None):
    now=time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db,db:
        prevention_schema(db)
        rows=db.execute("SELECT device,category,observed,sample,status,streak,result FROM prevention_state ORDER BY device,category LIMIT 24").fetchall()
    result=[]
    for device,category,observed,sample,status,streak,raw in rows:
        fresh=sample is not None and 0<=now-sample<=900 and 0<=now-observed<=900
        value=json.loads(raw) if fresh else {"status":"stale","authority":"none"}
        result.append({**value,"device":device,"category":category,"observed":observed,"sample_time":sample if fresh else None,"confirmations":streak if fresh else 0,"authority":"none"})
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
