"""F89: lightweight remote-site agent contract — buffer observations, never auto-replay writes."""
from .worker_diagnostics import log_worker_failure
from .worker_inputs import live_payload_or_skip, env_json, test_inject_enabled
import hashlib
import hmac
import json
import math
import re
import sqlite3
import time
from contextlib import closing

_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")


def _canonical_observation_body(events, connectivity_up, *, observed=None, nonce=None):
    payload = {"connectivity_up": connectivity_up, "events": events}
    if observed is not None:
        payload["observed"] = observed
    if nonce is not None:
        payload["nonce"] = nonce
    return json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")


def verify_agent_observation_mac(secret, agent_id, body_bytes, provided_mac):
    """HMAC-SHA256 hex digest over agent_id + canonical body; constant-time compare."""
    if not isinstance(secret, (str, bytes)) or secret == "" or secret == b"":
        return False
    if not isinstance(agent_id, str) or not isinstance(provided_mac, str):
        return False
    if not isinstance(body_bytes, (bytes, bytearray)):
        return False
    key = secret.encode("utf-8") if isinstance(secret, str) else secret
    material = agent_id.encode("utf-8") + b"\n" + bytes(body_bytes)
    expected = hmac.new(key, material, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, provided_mac)


def remote_agent_key_epoch(secret,agent):
    key=secret.encode("utf-8") if isinstance(secret,str) else secret
    return hmac.new(key,b"infraops:remote-key-epoch:v1:"+agent.encode("utf-8"),hashlib.sha256).hexdigest()


def remote_report_current(report,agent,enrollment,keys):
    if not isinstance(report,dict) or not isinstance(keys,dict):
        return False
    spec=next((s for s in remote_site_agent_enrollment(enrollment) if s["agent_id"]==agent),None)
    secret=keys.get(agent)
    return bool(spec and isinstance(secret,str) and len(secret.encode("utf-8"))>=32 and list(keys.values()).count(secret)==1 and report.get("agent_id")==agent and report.get("site_id")==spec["site_id"] and report.get("authenticated_transport") is True and isinstance(report.get("key_epoch"),str) and hmac.compare_digest(report["key_epoch"],remote_agent_key_epoch(secret,agent)))


def ingest_signed_observations(database, enrollment, agent_id, events, connectivity_up, *, secret, mac, now=None, observed=None, nonce=None):
    """Verify a signed observation batch and collect for that agent only.

    Never processes infrastructure_write kinds (rejected by buffer_observations).
    Requires finite observed timestamp + unique nonce to block replay.
    """
    if not isinstance(secret, (str, bytes)) or secret == "" or secret == b"":
        raise ValueError("Missing transport secret")
    if not isinstance(agent_id, str) or not _ID.fullmatch(agent_id):
        raise ValueError("Invalid agent_id")
    now = time.time() if now is None else now
    if type(now) not in (int,float) or not math.isfinite(now) or type(observed) not in (int, float) or not (now - 300 <= observed <= now + 5):
        raise ValueError("Stale or missing observation timestamp")
    if not isinstance(nonce, str) or not re.fullmatch(r"[A-Za-z0-9_-]{8,128}", nonce):
        raise ValueError("Invalid observation nonce")
    specs = remote_site_agent_enrollment(enrollment)
    entry = next((spec for spec in specs if spec["agent_id"] == agent_id), None)
    if entry is None:
        raise ValueError("Unknown agent_id")
    body = _canonical_observation_body(events, connectivity_up, observed=observed, nonce=nonce)
    if not verify_agent_observation_mac(secret, agent_id, body, mac):
        raise ValueError("Invalid observation MAC")
    buffered = buffer_observations(entry, events, connectivity_up, received=now, batch_observed=observed)
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("""CREATE TABLE IF NOT EXISTS remote_site_agent_nonces (
            agent_id TEXT NOT NULL, nonce TEXT NOT NULL, observed REAL NOT NULL,
            PRIMARY KEY(agent_id, nonce))""")
        db.execute("CREATE TABLE IF NOT EXISTS remote_site_agent_latest (agent_id TEXT PRIMARY KEY, observed REAL, result TEXT)")
        db.execute("DELETE FROM remote_site_agent_nonces WHERE observed<?", (now - 3600,))
        if db.execute("INSERT OR IGNORE INTO remote_site_agent_nonces VALUES (?,?,?)",
                      (agent_id, nonce, observed)).rowcount != 1:
            raise ValueError("Replayed observation nonce")
        # Update only the authenticated agent; do not reconcile enrollment here.
        prior = db.execute("SELECT observed FROM remote_site_agent_latest WHERE agent_id=?", (agent_id,)).fetchone()
        applied=prior is None or observed > prior[0]
        if applied:
            stored = {**buffered, "received_at": now, "authenticated_transport": True, "key_epoch":remote_agent_key_epoch(secret,agent_id)}
            db.execute("INSERT OR REPLACE INTO remote_site_agent_latest VALUES (?,?,?)",
                       (agent_id, observed, json.dumps(stored)))
    return {**buffered,"applied":applied,"status":"accepted" if applied else "superseded"}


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
        # Production remote writes remain disabled until external acceptance.
        # Enrollment may not claim write authority as True.
        if write_auth is True:
            raise ValueError("Remote write authority enrollment is blocked")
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


def buffer_observations(enrollment_entry, events, connectivity_up, *, received=None, batch_observed=None):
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
        payload=event.get("payload") if isinstance(event.get("payload"),dict) else {}
        source=event.get("observed")
        # A newly signed envelope cannot turn buffered historical events into
        # fresh evidence. Legacy batches remain visible but not live-verified.
        historical=event.get("held_during_outage") is not False
        source_valid=(type(source) in (int,float) and math.isfinite(source)
                      and received is not None and batch_observed is not None
                      and -5<=received-source<=300 and -5<=batch_observed-source<=300)
        buffered.append({
            "kind": kind,
            "payload": payload,
            "held_during_outage": not connectivity_up or event.get("held_during_outage") is True,
            "source_observed":source if source_valid else None,
            "live_evidence":bool(connectivity_up and not historical and source_valid),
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


def remote_site_reconcile_enrollment(database, enrollment):
    """Revoke cached agents without discarding nonce history."""
    active = {s["agent_id"]:s["site_id"] for s in remote_site_agent_enrollment(enrollment)}
    with closing(sqlite3.connect(database)) as db, db:
        db.execute("BEGIN IMMEDIATE")
        db.execute("CREATE TABLE IF NOT EXISTS remote_site_agent_latest (agent_id TEXT PRIMARY KEY, observed REAL, result TEXT)")
        for ident,raw in db.execute("SELECT agent_id,result FROM remote_site_agent_latest").fetchall():
            if ident not in active or json.loads(raw).get("site_id") != active[ident]:
                db.execute("DELETE FROM remote_site_agent_latest WHERE agent_id=?",(ident,))


def remote_site_agent_snapshot(database, now=None, *, enrollment=None, keys=None):
    now = time.time() if now is None else now
    with closing(sqlite3.connect(database)) as db:
        if not db.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name='remote_site_agent_latest'").fetchone():
            return {"agents": [], "authority": "none", "automatic_write_replay": False}
        rows = db.execute("SELECT agent_id,observed,result FROM remote_site_agent_latest ORDER BY agent_id LIMIT 8").fetchall()
    agents = []
    for agent_id, stamp, raw in rows:
        value = json.loads(raw)
        if enrollment is not None and not remote_report_current(value,agent_id,enrollment,keys):
            continue
        value.pop("key_epoch",None)
        if not -5 <= now - stamp <= 300:
            value["connectivity_up"]=False
            value["sync_observations_on_reconnect"]=False
            value["status"] = "stale"
        for event in value.get("buffered",[]):
            source=event.get("source_observed")
            if value.get("connectivity_up") is not True or type(source) not in (int,float) or not -5<=now-source<=300:
                event["live_evidence"]=False
        value["authority"] = "none"
        agents.append({"agent_id": agent_id, "observed": stamp, **value})
    return {"agents": agents, "authority": "none", "automatic_write_replay": False}


def remote_site_ingest_request(database, payload, mac, enrollment, keys, now=None):
    """Production ingress: per-agent credentials, no write authority."""
    if not isinstance(payload, dict) or set(payload) != {"agent_id", "events", "connectivity_up", "observed", "nonce"}:
        raise ValueError("Invalid signed observation")
    agent = payload["agent_id"]
    if not isinstance(agent, str) or not isinstance(keys, dict):
        raise ValueError("Invalid agent")
    secret = keys.get(agent)
    if not isinstance(secret, str) or len(secret.encode("utf-8")) < 32 or list(keys.values()).count(secret) != 1:
        raise ValueError("Agent key unavailable")
    return ingest_signed_observations(database, enrollment, agent, payload["events"],
        payload["connectivity_up"], secret=secret, mac=mac, now=now,
        observed=payload["observed"], nonce=payload["nonce"])


def remote_site_agent_worker():
    import os
    while True:
        try:
            from .worker_inputs import env_flag, env_raw
            if env_flag("INFRAOPS_REMOTE_SITE_AGENT_ENABLED"):
                remote_site_reconcile_enrollment(DB,env_json("INFRAOPS_REMOTE_SITE_AGENT_ENROLLMENT","[]"))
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
                # BUG-220: signed observation transport under TEST_INJECT only.
                # Without TRANSPORT_SECRET, do not fabricate observations from env.
                secret = env_raw("INFRAOPS_REMOTE_SITE_AGENT_TRANSPORT_SECRET") or ""
                if secret and test_inject_enabled("INFRAOPS_REMOTE_SITE_AGENT_TEST_INJECT"):
                    signed_body = os.environ.get("INFRAOPS_REMOTE_SITE_AGENT_SIGNED_BODY")
                    signed_mac = os.environ.get("INFRAOPS_REMOTE_SITE_AGENT_SIGNED_MAC")
                    if signed_body and signed_mac:
                        payload = json.loads(signed_body)
                        ingest_signed_observations(
                            DB,
                            env_json("INFRAOPS_REMOTE_SITE_AGENT_ENROLLMENT", "[]"),
                            payload["agent_id"],
                            payload["events"],
                            payload["connectivity_up"],
                            secret=secret,
                            mac=signed_mac,
                            observed=payload.get("observed"),
                            nonce=payload.get("nonce"),
                        )
        except Exception as exc:
            log_worker_failure('remote_site_agent', exc)
        time.sleep(120)
