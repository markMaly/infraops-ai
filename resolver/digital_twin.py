"""Read-only digital twin projection. Observations and enrolled dependencies stay separate."""
import os
import json
import sqlite3
from contextlib import closing
from .change_impact import change_impact
from .topology_graph import topology_graph_snapshot

def digital_twin_snapshot(database):
    graph=topology_graph_snapshot(database)
    try:
        dependencies=json.loads(os.environ.get("INFRAOPS_DEPENDENCIES","{}"))
        critical=json.loads(os.environ.get("INFRAOPS_CRITICAL_DEVICES","[]"))
        management=json.loads(os.environ.get("INFRAOPS_MANAGEMENT_DEVICES","[]"))
        # Validate graph even when it contains no enrolled target.
        change_impact("validation-probe",dependencies,critical,management,"service")
    except (ValueError,TypeError):
        return {**graph,"dependency_status":"invalid","dependencies":[],"enrolled_devices":[],"active_alerts":{},"authority":"none"}
    devices=set(dependencies)|{p for parents in dependencies.values() for p in parents}
    alerts={}
    try:
        aliases=json.loads(os.environ.get("INFRAOPS_ALERT_DEVICE_MAP","{}"))
        if not isinstance(aliases,dict):
            raise ValueError("Invalid alias inventory")
        with closing(sqlite3.connect(database)) as db:
            rows=db.execute("SELECT c.phase,i.event FROM resolver_cases c JOIN incidents i ON i.id=c.id WHERE c.grafana='firing' LIMIT 200").fetchall()
        for phase,raw in rows:
            instance=json.loads(raw).get("labels",{}).get("instance")
            target=aliases.get(instance) if isinstance(instance,str) else None
            if isinstance(target,str) and target in devices:
                alerts[target]=alerts.get(target,0)+1
    except (ValueError,TypeError,AttributeError,sqlite3.Error):
        alerts={}
    return {**graph,"dependency_status":"enrolled" if devices else "not_configured","dependencies":[{"source":parent,"target":device,"kind":"enrolled_dependency","confidence":"administrator_enrolled"} for device in sorted(dependencies) for parent in sorted(set(dependencies[device]))],"enrolled_devices":sorted(devices),"critical_devices":sorted(set(critical)),"management_devices":sorted(set(management)),"active_alerts":alerts,"authority":"none"}

def simulate_twin_change(target,scope):
    dependencies=json.loads(os.environ.get("INFRAOPS_DEPENDENCIES","{}"))
    critical=json.loads(os.environ.get("INFRAOPS_CRITICAL_DEVICES","[]"))
    management=json.loads(os.environ.get("INFRAOPS_MANAGEMENT_DEVICES","[]"))
    return {**change_impact(target,dependencies,critical,management,scope),"simulation_only":True}
