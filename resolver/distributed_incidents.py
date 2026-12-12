"""F91: cross-site incident coordination with evidence-backed grouping only."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json
import json
import uuid
import math
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
SCOPES = frozenset(("local", "global"))


def distributed_incident_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 64:
        raise ValueError("Invalid distributed incident enrollment")
    result, seen = [], set()
    for entry in entries:
        required = {"incident_id", "site_id", "resource_id", "scope"}
        if not isinstance(entry, dict) or not required.issubset(entry) or set(entry) - required - {"depends_on", "global_id"}:
            raise ValueError("Invalid incident enrollment")
        iid, site, resource, scope = entry["incident_id"], entry["site_id"], entry["resource_id"], entry["scope"]
        if any(not isinstance(v, str) or not _ID.fullmatch(v) for v in (iid, site, resource)):
            raise ValueError("Invalid incident identity")
        if site not in ("bernolakovo", "malachov", "shared"):
            raise ValueError("Invalid site_id")
        if scope not in SCOPES:
            raise ValueError("Invalid scope")
        depends = entry.get("depends_on") or []
        if not isinstance(depends, list) or len(depends) > 16 or any(
            not isinstance(d, str) or not _ID.fullmatch(d) for d in depends
        ):
            raise ValueError("Invalid depends_on")
        if (site, iid) in seen:
            raise ValueError("Duplicate incident_id")
        seen.add((site, iid))
        result.append({
            "incident_id": iid,
            "site_id": site,
            "resource_id": resource,
            "global_id": f"{site}:incident:{iid}",
            "scope": scope,
            "depends_on": list(depends),
        })
    return result


def coordinate_incidents(enrollment, evidence, now=None):
    now=time.time() if now is None else now
    """Group only when dependency evidence supports a shared cause."""
    specs = distributed_incident_enrollment(enrollment)
    if not isinstance(evidence, dict):
        raise ValueError("Invalid evidence")
    shared_causes = evidence.get("shared_causes") if isinstance(evidence.get("shared_causes"), list) else []
    cause_index = {}
    ambiguous=set()
    if len(shared_causes)>128:
        raise ValueError("Too many shared causes")
    for cause in shared_causes:
        if not isinstance(cause, dict):
            continue
        dep = cause.get("dependency")
        stamp=cause.get("observed")
        if isinstance(dep,str) and _ID.fullmatch(dep) and cause.get("verified") is True and type(stamp) in (int,float) and math.isfinite(stamp) and -5<=now-stamp<=120:
            if dep in cause_index:
                ambiguous.add(dep)
            cause_index[dep]={"dependency":dep,"observed":stamp,"verified":True}
    for dep in ambiguous:
        cause_index.pop(dep,None)
    groups, local_only = [], []
    used = set()
    for spec in specs:
        matched = None
        for dep in spec["depends_on"] if spec["scope"]=="global" else []:
            if dep in cause_index:
                matched = cause_index[dep]
                break
        item = {
            **spec,
            "shared_cause": matched,
            "recovery_lock": None,
            "proposed_lock_domain": matched["dependency"] if matched else None,
            "authority": "none",
        }
        if matched:
            key = matched["dependency"]
            if key not in used:
                used.add(key)
                groups.append({
                    "dependency": key,
                    "cause": matched,
                    "incidents": [item],
                    "conflicting_recovery_prevented": False,
                    "coordination_enforced": False,
                    "authority": "none",
                })
            else:
                for group in groups:
                    if group["dependency"] == key:
                        group["incidents"].append(item)
                        break
        else:
            local_only.append(item)
    return {
        "groups": groups,
        "local_incidents": local_only,
        "globally_unique_ids": True,
        "conflicting_cross_site_recovery": None,
        "authority": "none",
    }


def cross_site_coordination_schema(db):
    db.execute("""CREATE TABLE IF NOT EXISTS cross_site_coordination_claims (
        dependency TEXT PRIMARY KEY, owner TEXT NOT NULL, token TEXT NOT NULL UNIQUE,
        generation INTEGER NOT NULL, claimed REAL NOT NULL, state TEXT NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS cross_site_coordination_history (
        seq INTEGER PRIMARY KEY, dependency TEXT, owner TEXT, generation INTEGER,
        state TEXT, observed REAL)""")


def cross_site_coordination_claim(database, dependency, owner, generation, now=None):
    """Central, durable coordination claim. No TTL-based automatic ownership transfer."""
    now = time.time() if now is None else now
    if not all(isinstance(x,str) and _ID.fullmatch(x) for x in (dependency,owner)) or type(generation) is not int or generation < 1 or type(now) not in (int,float) or not math.isfinite(now) or now<0:
        raise ValueError("Invalid coordination claim")
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        cross_site_coordination_schema(db)
        if db.execute("SELECT 1 FROM cross_site_coordination_claims WHERE dependency=?", (dependency,)).fetchone():
            return None
        token = uuid.uuid4().hex
        db.execute("INSERT INTO cross_site_coordination_claims VALUES (?,?,?,?,?,'claimed')", (dependency,owner,token,generation,now))
        db.execute("INSERT INTO cross_site_coordination_history(dependency,owner,generation,state,observed) VALUES (?,?,?,'claimed',?)", (dependency,owner,generation,now))
        return token


def cross_site_coordination_finish(database, dependency, owner, generation, token, *, verified_complete=False, proof_reader=None, now=None):
    """Release only on trusted completion, otherwise retain quarantine for reconciliation."""
    now = time.time() if now is None else now
    # Validate identity before invoking any external evidence reader.
    if not all(isinstance(x,str) and _ID.fullmatch(x) for x in (dependency,owner)) or type(generation) is not int or generation<1 or not isinstance(token,str) or not re.fullmatch(r"[a-f0-9]{32}",token) or type(now) not in (int,float) or not math.isfinite(now) or now<0 or type(verified_complete) is not bool:
        return False
    try:
        proof = proof_reader(dependency,owner,generation,token) if verified_complete is True and callable(proof_reader) else None
    except Exception:
        return False
    if verified_complete is True:
        if not isinstance(proof,dict) or any(proof.get(k)!=v for k,v in zip(("dependency","owner","generation","token"),(dependency,owner,generation,token))) or type(proof.get("generation")) is not int or proof.get("quiescent") is not True or proof.get("terminal") is not True or not isinstance(proof.get("executor_id"),str) or not proof["executor_id"] or not isinstance(proof.get("evidence_id"),str) or not proof["evidence_id"]:
            return False
        stamp = proof.get("observed")
        if type(stamp) not in (int,float) or not math.isfinite(stamp) or stamp<0 or not -5 <= now-stamp <= 60:
            return False
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        cross_site_coordination_schema(db)
        key = (dependency,owner,generation,token)
        row = db.execute("SELECT claimed FROM cross_site_coordination_claims WHERE dependency=? AND owner=? AND generation=? AND token=?",key).fetchone()
        if not row or type(row[0]) not in (int,float) or not math.isfinite(row[0]) or not 0<=row[0]<=now or (verified_complete is True and stamp < row[0]):
            return False
        state = "released" if verified_complete is True else "quarantined"
        if verified_complete is True:
            db.execute("DELETE FROM cross_site_coordination_claims WHERE dependency=? AND owner=? AND generation=? AND token=?", key)
        else:
            db.execute("UPDATE cross_site_coordination_claims SET state='quarantined' WHERE dependency=? AND owner=? AND generation=? AND token=?",key)
        db.execute("INSERT INTO cross_site_coordination_history(dependency,owner,generation,state,observed) VALUES (?,?,?,?,?)", (dependency,owner,generation,state,now))
        return True


def cross_site_coordination_snapshot(database):
    with closing(sqlite3.connect(database)) as db, db:
        cross_site_coordination_schema(db)
        return [{"dependency":r[0],"owner":r[1],"generation":r[2],"state":r[3],"claimed":r[4]} for r in db.execute("SELECT dependency,owner,generation,state,claimed FROM cross_site_coordination_claims ORDER BY dependency")]


def distributed_incidents_collect(database, enrollment, evidence, now=None):
    now = time.time() if now is None else now
    result = coordinate_incidents(enrollment, evidence or {},now)
    if evidence is None:
        result.update(status="unavailable",reason="live_collector_not_configured",fabricated=False)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS distributed_incidents_latest (scope TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        prior = db.execute("SELECT observed FROM distributed_incidents_latest WHERE scope=?", ("global",)).fetchone()
        if prior and prior[0] >= now:
            return
        db.execute(
            "INSERT OR REPLACE INTO distributed_incidents_latest VALUES (?,?,?)",
            ("global", now, json.dumps(result)),
        )


def distributed_incidents_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute(
            "SELECT 1 FROM sqlite_master WHERE type='table' AND name='distributed_incidents_latest'"
        ).fetchone():
            return {
                "groups": [],
                "local_incidents": [],
                "authority": "none",
                "conflicting_cross_site_recovery": None,
                "globally_unique_ids": True,
            }
        row = db.execute(
            "SELECT observed,result FROM distributed_incidents_latest WHERE scope=? LIMIT 1", ("global",)
        ).fetchone()
    if not row:
        return {
            "groups": [],
            "local_incidents": [],
            "authority": "none",
            "conflicting_cross_site_recovery": None,
            "globally_unique_ids": True,
        }
    stamp, raw = row
    value = json.loads(raw)
    if not -5 <= now - stamp <= 120 or any(type(g.get("cause",{}).get("observed")) not in (int,float) or not -5<=now-g["cause"]["observed"]<=120 for g in value.get("groups",[])):
        value["status"] = "stale"
        for group in value.get("groups",[]):
            for incident in group["incidents"]:
                value.setdefault("local_incidents",[]).append({**incident,"shared_cause":None,"proposed_lock_domain":None})
        value["groups"]=[]
    value["authority"] = "none"
    value["conflicting_cross_site_recovery"] = None
    value["globally_unique_ids"] = True
    value["observed"] = stamp
    value["coordination_claims"] = cross_site_coordination_snapshot(database)
    return value


def distributed_incidents_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_DISTRIBUTED_INCIDENTS_ENABLED") == "1":
                distributed_incidents_collect(
                    DB,
                    json.loads(os.environ.get("INFRAOPS_DISTRIBUTED_INCIDENT_ENROLLMENT", "[]")),
                    live_payload_or_skip("INFRAOPS_DISTRIBUTED_INCIDENT_TEST_INJECT", "INFRAOPS_DISTRIBUTED_INCIDENT_EVIDENCE", "{}"),
                )
        except Exception as exc:
            log_worker_failure('distributed_incidents', exc)
        time.sleep(120)
