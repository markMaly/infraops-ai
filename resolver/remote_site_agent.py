"""F89: lightweight remote-site agent contract — buffer observations, never auto-replay writes."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json
import json
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def remote_site_agent_enrollment(entries):
    if not isinstance(entries, list) or len(entries) > 8:
        raise ValueError("Invalid remote-site agent enrollment")
    result, seen = [], set()
    for entry in entries:
        required = {"agent_id", "site_id", "write_authority_enrolled"}
        if not isinstance(entry, dict) or not required.issubset(entry) or set(entry) - required - {"capabilities"}:
            raise ValueError("Invalid remote agent")
        agent_id, site_id, write_auth = entry["agent_id"], entry["site_id"], entry["write_authority_enrolled"]
        if not isinstance(agent_id, str) or not _ID.fullmatch(agent_id) or agent_id in seen:
            raise ValueError("Invalid agent_id")
        if site_id not in ("malachov", "bernolakovo"):
            raise ValueError("Invalid site_id")
        if write_auth is not True and write_auth is not False:
            raise ValueError("Invalid write_authority_enrolled")
        caps = entry.get("capabilities") or [
            "local_observations",
            "local_health",
            "event_buffering",
            "local_inventory",
            "site_diagnostics",
        ]
        allowed = frozenset((
            "local_observations",
            "local_health",
            "event_buffering",
            "local_inventory",
            "site_diagnostics",
            "secure_control_plane_sync",
        ))
        if not isinstance(caps, list) or len(caps) > 16 or any(c not in allowed for c in caps):
            raise ValueError("Invalid capabilities")
        seen.add(agent_id)
        result.append({
            "agent_id": agent_id,
            "site_id": site_id,
            "write_authority_enrolled": bool(write_auth),
            "capabilities": list(caps),
        })
    return result


def buffer_observations(enrollment_entry, events, connectivity_up):
    """Queue local events while disconnected; never auto-replay infrastructure writes."""
    if not isinstance(enrollment_entry, dict):
        raise ValueError("Invalid enrollment entry")
    if connectivity_up is not True and connectivity_up is not False:
        raise ValueError("Invalid connectivity_up")
    if not isinstance(events, list) or len(events) > 256:
        raise ValueError("Invalid events")
    buffered, rejected = [], []
    for event in events:
        if not isinstance(event, dict) or "kind" not in event:
            raise ValueError("Invalid event")
        kind = event["kind"]
        if kind in ("infrastructure_write", "remote_write", "config_apply"):
            rejected.append({
                "kind": kind,
                "reason": "queued_writes_never_auto_replayed",
                "requires_local_enforcement": True,
            })
            continue
        if kind not in ("observation", "health", "inventory", "diagnostic"):
            raise ValueError("Unsupported event kind")
        buffered.append({
            "kind": kind,
            "payload": event.get("payload") if isinstance(event.get("payload"), dict) else {},
            "held_during_outage": not connectivity_up,
        })
    return {
        "agent_id": enrollment_entry["agent_id"],
        "site_id": enrollment_entry["site_id"],
        "connectivity_up": connectivity_up,
        "buffered": buffered,
        "rejected_writes": rejected,
        "automatic_write_replay": False,
        "write_authority_enrolled": bool(enrollment_entry.get("write_authority_enrolled")),
        "sync_observations_on_reconnect": connectivity_up,
        "authority": "none",
    }


def remote_site_agent_collect(database, enrollment, events_by_agent, connectivity=None, now=None):
    now = time.time() if now is None else now
    specs = remote_site_agent_enrollment(enrollment)
    if not isinstance(events_by_agent, dict):
        raise ValueError("Invalid events_by_agent")
    connectivity = connectivity if isinstance(connectivity, dict) else {}
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("CREATE TABLE IF NOT EXISTS remote_site_agent_latest (agent_id TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("BEGIN IMMEDIATE")
        active = set()
        for spec in specs:
            active.add(spec["agent_id"])
            prior = db.execute("SELECT observed FROM remote_site_agent_latest WHERE agent_id=?", (spec["agent_id"],)).fetchone()
            if prior and prior[0] >= now:
                continue
            # BUG-243: missing/invalid connectivity must not default to up.
            up = connectivity.get(spec["agent_id"])
            if up is not True and up is not False:
                up = False
            result = buffer_observations(spec, events_by_agent.get(spec["agent_id"], []), up)
            db.execute(
                "INSERT OR REPLACE INTO remote_site_agent_latest VALUES (?,?,?)",
                (spec["agent_id"], now, json.dumps(result)),
            )
        for (agent_id,) in db.execute("SELECT agent_id FROM remote_site_agent_latest").fetchall():
            if agent_id not in active:
                db.execute("DELETE FROM remote_site_agent_latest WHERE agent_id=? AND observed<=?", (agent_id, now))


def remote_site_agent_snapshot(database, now=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='remote_site_agent_latest'").fetchone():
            return {"agents": [], "authority": "none", "automatic_write_replay": False}
        rows = db.execute("SELECT agent_id,observed,result FROM remote_site_agent_latest ORDER BY agent_id LIMIT 8").fetchall()
    agents = []
    for agent_id, stamp, raw in rows:
        value = json.loads(raw)
        if not -5 <= now - stamp <= 1800:
            value["status"] = "stale"
        value["authority"] = "none"
        agents.append({"agent_id": agent_id, "observed": stamp, **value})
    return {"agents": agents, "authority": "none", "automatic_write_replay": False}


def remote_site_agent_worker():
    import os
    while True:
        try:
            if os.environ.get("INFRAOPS_REMOTE_SITE_AGENT_ENABLED") == "1":
                events = live_payload_or_skip(
                    "INFRAOPS_REMOTE_SITE_AGENT_TEST_INJECT",
                    "INFRAOPS_REMOTE_SITE_AGENT_EVENTS",
                    "{}",
                )
                connectivity = live_payload_or_skip(
                    "INFRAOPS_REMOTE_SITE_AGENT_TEST_INJECT",
                    "INFRAOPS_REMOTE_SITE_AGENT_CONNECTIVITY",
                    "{}",
                )
                if events is not None and connectivity is not None:
                    remote_site_agent_collect(
                        DB,
                        env_json("INFRAOPS_REMOTE_SITE_AGENT_ENROLLMENT", "[]"),
                        events,
                        connectivity,
                    )
        except Exception as exc:
            log_worker_failure('remote_site_agent', exc)
        time.sleep(120)
