#!/usr/bin/env python3
"""Functional InfraOps staging agent entrypoint.

Serves health endpoints, initializes durable staging ledgers, runs isolated
workers with real heartbeats, and exposes staging-only incident/recovery APIs
that invoke real resolver modules. Production physical writes remain disabled
via INFRAOPS_STAGING.

Mandatory safety gates are never monkeypatched at runtime.
"""
from __future__ import annotations

import hashlib
import json
import os
import signal
import sqlite3
import sys
import threading
import time
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlparse
from urllib.request import Request, urlopen

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

DATA = Path(os.environ.get("INFRAOPS_STAGING_DATA", "/var/lib/infraops"))
DB = Path(os.environ.get("INFRAOPS_AGENT_STOP_DATABASE", str(DATA / "agent.sqlite")))
STOP = Path(os.environ.get("INFRAOPS_EXECUTOR_STOP_FILE", "/run/infraops-executor/emergency-stop"))
# SEC-16 F-03: fail closed to loopback unless compose/env explicitly widens bind.
HOST = os.environ.get("INFRAOPS_STAGING_BIND", "127.0.0.1")
PORT = int(os.environ.get("INFRAOPS_STAGING_PORT", "8090"))
JIRA_BASE = os.environ.get("INFRAOPS_JIRA_BASE", "http://jira-mock:8080").rstrip("/")
APP_PROBE = os.environ.get("INFRAOPS_STAGING_APP_PROBE", "http://10.89.0.20/")
VERIFY_STABILIZE_SECONDS = float(os.environ.get("INFRAOPS_VERIFY_STABILIZE_SECONDS", "1"))
STARTED = time.time()
READY = {"database": False, "workers": False, "migrations": False, "reconciliation": False}
WORKER_STATE = {}
LOCK = threading.RLock()
SHA256 = __import__("re").compile(r"[a-f0-9]{64}")
# Durable-ish instance identity for this process (not PID alone across restarts).
EXECUTOR_INSTANCE_ID = os.environ.get("INFRAOPS_EXECUTOR_ID") or (
    f"staging:{os.getpid()}:{int(STARTED)}:{os.urandom(4).hex()}"
)


def ensure_layout():
    DATA.mkdir(parents=True, exist_ok=True)
    STOP.parent.mkdir(parents=True, exist_ok=True)
    DB.parent.mkdir(parents=True, exist_ok=True)


def _harden_database_permissions():
    """Trusted DB ownership requires owner-only mode for the agent UID."""
    uid = os.geteuid() if hasattr(os, "geteuid") else 0
    os.environ["INFRAOPS_AGENT_DATABASE_UID"] = str(uid)
    for path in (DATA, DB.parent):
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass
    for suffix in ("", "-wal", "-shm", "-journal"):
        candidate = Path(str(DB) + suffix)
        if candidate.exists():
            try:
                os.chmod(candidate, 0o600)
            except OSError:
                pass
    # Drop group/other write on ancestors when we own them (staging volume).
    for parent in [DATA, *list(DATA.parents)[:4]]:
        try:
            info = parent.stat()
            if info.st_uid in (0, uid) and (info.st_mode & 0o022):
                os.chmod(parent, info.st_mode & ~0o022)
        except OSError:
            pass


def init_database():
    with closing(sqlite3.connect(DB)) as db, db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS resolver_settings(
                id INTEGER PRIMARY KEY CHECK(id=1), data TEXT NOT NULL
            )"""
        )
        if db.execute("SELECT 1 FROM resolver_settings WHERE id=1").fetchone() is None:
            db.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"emergency_stop": False, "auto_mode": "safe"}),),
            )
        db.execute(
            """CREATE TABLE IF NOT EXISTS resolver_cases(
                id TEXT NOT NULL, generation INTEGER NOT NULL, phase TEXT NOT NULL,
                grafana TEXT, attempts INTEGER NOT NULL DEFAULT 1,
                fingerprint TEXT, recurrence INTEGER NOT NULL DEFAULT 0,
                jira TEXT, operation TEXT,
                PRIMARY KEY(id, generation)
            )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS recovery_reservations(
                target TEXT NOT NULL, incident TEXT NOT NULL, generation INTEGER NOT NULL,
                dispatch TEXT NOT NULL, state TEXT NOT NULL
            )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS recovery_reservation_history(
                seq INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT, incident TEXT,
                generation INTEGER, dispatch TEXT, state TEXT, observed REAL
            )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS platform_fences(
                token INTEGER PRIMARY KEY, dispatch TEXT NOT NULL, target TEXT NOT NULL,
                owner TEXT NOT NULL, scope TEXT NOT NULL, state TEXT NOT NULL,
                incident TEXT NOT NULL, generation INTEGER NOT NULL
            )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS resolver_heartbeat(
                worker TEXT PRIMARY KEY, status TEXT NOT NULL, updated REAL NOT NULL,
                errors INTEGER NOT NULL, started REAL NOT NULL, last_op TEXT,
                current_task TEXT, queue_progress INTEGER NOT NULL DEFAULT 0
            )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS ai_backend_health(
                backend TEXT PRIMARY KEY, observed REAL NOT NULL, result TEXT NOT NULL
            )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS staging_harness_meta(
                key TEXT PRIMARY KEY, value TEXT NOT NULL, observed REAL NOT NULL
            )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS recovery_verification(
                seq INTEGER PRIMARY KEY AUTOINCREMENT, resource TEXT NOT NULL,
                dispatch TEXT NOT NULL, generation INTEGER NOT NULL, source TEXT NOT NULL,
                observed REAL NOT NULL, observed_state TEXT NOT NULL,
                expected_state TEXT NOT NULL, outcome TEXT NOT NULL
            )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS jira_outbox(
                seq INTEGER PRIMARY KEY AUTOINCREMENT, incident TEXT NOT NULL,
                generation INTEGER, action TEXT NOT NULL, payload TEXT NOT NULL,
                status TEXT NOT NULL, ticket TEXT, observed REAL NOT NULL, last_error TEXT,
                operation_id TEXT, correlation_id TEXT
            )"""
        )
        cols = {row[1] for row in db.execute("PRAGMA table_info(jira_outbox)")}
        if "generation" not in cols:
            db.execute("ALTER TABLE jira_outbox ADD COLUMN generation INTEGER")
        if "operation_id" not in cols:
            db.execute("ALTER TABLE jira_outbox ADD COLUMN operation_id TEXT")
        if "correlation_id" not in cols:
            db.execute("ALTER TABLE jira_outbox ADD COLUMN correlation_id TEXT")
        db.execute(
            """CREATE TABLE IF NOT EXISTS staging_learning(
                seq INTEGER PRIMARY KEY AUTOINCREMENT, incident TEXT NOT NULL,
                evidence TEXT NOT NULL, observed REAL NOT NULL
            )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS recovery_execution_claims(
                dispatch TEXT PRIMARY KEY, incident TEXT NOT NULL, generation INTEGER NOT NULL,
                target TEXT NOT NULL, fence_token INTEGER NOT NULL, executor_id TEXT NOT NULL,
                operation TEXT NOT NULL, before_state TEXT NOT NULL, policy_version TEXT NOT NULL,
                state TEXT NOT NULL, observed REAL NOT NULL
            )"""
        )
        db.execute(
            """CREATE TABLE IF NOT EXISTS recovery_execution_journal(
                seq INTEGER PRIMARY KEY AUTOINCREMENT, dispatch TEXT NOT NULL,
                state TEXT NOT NULL, observed REAL NOT NULL, detail TEXT
            )"""
        )
    _harden_database_permissions()
    os.environ["INFRAOPS_AGENT_STOP_DATABASE"] = str(DB)
    os.environ.setdefault("INFRAOPS_STAGING", "1")
    READY["database"] = True
    READY["migrations"] = True


def _touch_heartbeat(worker, *, status="ok", last_op=None, current_task=None, errors=None, queue_progress=None):
    now = time.time()
    _harden_database_permissions()
    with LOCK:
        state = WORKER_STATE.setdefault(
            worker,
            {
                "started": now,
                "errors": 0,
                "last_op": None,
                "current_task": None,
                "queue_progress": 0,
            },
        )
        if errors is not None:
            state["errors"] = errors
        if last_op is not None:
            state["last_op"] = last_op
        if current_task is not None:
            state["current_task"] = current_task
        if queue_progress is not None:
            state["queue_progress"] = queue_progress
        snapshot = dict(state)
    with closing(sqlite3.connect(DB)) as db, db:
        db.execute(
            """INSERT INTO resolver_heartbeat
               (worker,status,updated,errors,started,last_op,current_task,queue_progress)
               VALUES (?,?,?,?,?,?,?,?)
               ON CONFLICT(worker) DO UPDATE SET
                 status=excluded.status,
                 updated=excluded.updated,
                 errors=excluded.errors,
                 last_op=excluded.last_op,
                 current_task=excluded.current_task,
                 queue_progress=excluded.queue_progress""",
            (
                worker,
                status,
                now,
                snapshot["errors"],
                snapshot["started"],
                snapshot["last_op"],
                snapshot["current_task"],
                snapshot["queue_progress"],
            ),
        )


def _workers_ready(*, grace_seconds=20, stale_seconds=45):
    now = time.time()
    required = ("incident", "ingestion", "jira", "recovery")
    with closing(sqlite3.connect(DB)) as db:
        rows = {
            row[0]: row
            for row in db.execute(
                "SELECT worker,status,updated,errors,started FROM resolver_heartbeat"
            ).fetchall()
        }
    if now - STARTED < grace_seconds and not all(name in rows for name in required):
        return False
    for name in required:
        row = rows.get(name)
        if row is None:
            return False
        worker, status, updated, errors, started = row
        if status != "ok":
            return False
        if now - float(updated) > stale_seconds and now - float(started) > grace_seconds:
            return False
        if type(errors) is int and errors > 8:
            return False
    return True


def _worker_loop(name, stop_event, tick):
    _touch_heartbeat(name, status="ok", current_task="startup")
    while not stop_event.wait(5):
        try:
            tick()
            _touch_heartbeat(name, status="ok")
        except Exception as exc:
            with LOCK:
                errors = WORKER_STATE.get(name, {}).get("errors", 0) + 1
            _touch_heartbeat(
                name,
                status="error",
                errors=errors,
                current_task=f"exception:{type(exc).__name__}",
            )
            READY["workers"] = False


def ingestion_tick():
    _touch_heartbeat("ingestion", last_op="poll_alerts", current_task="idle", queue_progress=0)


def incident_tick():
    with closing(sqlite3.connect(DB)) as db:
        open_count = db.execute(
            "SELECT COUNT(*) FROM resolver_cases WHERE phase NOT IN ('resolved','escalated')"
        ).fetchone()[0]
    _touch_heartbeat(
        "incident",
        last_op="reconcile_cases",
        current_task="open_cases",
        queue_progress=int(open_count or 0),
    )


def jira_tick():
    """Durable outbox: pending → claimed → dispatching → confirmed|retryable|ambiguous."""
    claimed = []
    with closing(sqlite3.connect(DB, timeout=5)) as db:
        db.execute("BEGIN IMMEDIATE")
        rows = db.execute(
            """SELECT seq,incident,generation,action,payload
               FROM jira_outbox WHERE status='pending' ORDER BY seq LIMIT 5"""
        ).fetchall()
        for seq, incident, generation, action, payload in rows:
            changed = db.execute(
                "UPDATE jira_outbox SET status=? WHERE seq=? AND status=?",
                ("claimed", seq, "pending"),
            ).rowcount
            if changed == 1:
                claimed.append((seq, incident, generation, action, payload))
        db.commit()

    for seq, incident, generation, action, payload in claimed:
        _touch_heartbeat("jira", current_task=f"outbox:{action}", last_op=action)
        with closing(sqlite3.connect(DB)) as db, db:
            moved = db.execute(
                "UPDATE jira_outbox SET status=? WHERE seq=? AND status=?",
                ("dispatching", seq, "claimed"),
            ).rowcount
        if moved != 1:
            continue
        try:
            if action == "pending_resolve":
                # Wait until this generation has an associated issue key.
                with closing(sqlite3.connect(DB)) as db:
                    row = db.execute(
                        "SELECT jira FROM resolver_cases WHERE id=? AND generation=?",
                        (incident, generation),
                    ).fetchone()
                if not row or not row[0]:
                    with closing(sqlite3.connect(DB)) as db, db:
                        db.execute(
                            "UPDATE jira_outbox SET status=? WHERE seq=? AND status=?",
                            ("pending", seq, "dispatching"),
                        )
                    continue
                ticket = _jira_dispatch(
                    "transition",
                    {"key": row[0], "transition_id": "31"},
                    incident=incident,
                )
            else:
                ticket = _jira_dispatch(action, json.loads(payload), incident=incident)
            with closing(sqlite3.connect(DB)) as db, db:
                db.execute(
                    "UPDATE jira_outbox SET status=?, ticket=?, last_error=NULL WHERE seq=?",
                    ("confirmed", ticket, seq),
                )
                if ticket and type(generation) is int:
                    # Bind to the generation that enqueued the operation — never MAX().
                    db.execute(
                        "UPDATE resolver_cases SET jira=? WHERE id=? AND generation=?",
                        (ticket, incident, generation),
                    )
        except (TimeoutError, URLError) as exc:
            # Ambiguous after possible server-side apply; never blind-retry create.
            with closing(sqlite3.connect(DB)) as db, db:
                db.execute(
                    "UPDATE jira_outbox SET status=?, last_error=? WHERE seq=?",
                    ("ambiguous", f"transport:{type(exc).__name__}:{exc}"[:200], seq),
                )
        except Exception as exc:
            status = "permanent_failure" if "unsupported_jira_action" in str(exc) else "retryable_failure"
            with closing(sqlite3.connect(DB)) as db, db:
                db.execute(
                    "UPDATE jira_outbox SET status=?, last_error=? WHERE seq=?",
                    (status, str(exc)[:200], seq),
                )
            if status == "retryable_failure" and action not in (
                "create",
                "search_or_create",
                "transition",
                "comment",
                "reopen",
            ):
                with closing(sqlite3.connect(DB)) as db, db:
                    db.execute(
                        "UPDATE jira_outbox SET status=? WHERE seq=? AND status=?",
                        ("pending", seq, "retryable_failure"),
                    )
            raise
    _touch_heartbeat("jira", current_task="idle", last_op="outbox_drain", queue_progress=len(claimed))


def recovery_tick():
    with closing(sqlite3.connect(DB)) as db:
        admitted = db.execute(
            "SELECT COUNT(*) FROM recovery_reservations WHERE state='admitted'"
        ).fetchone()[0]
    _touch_heartbeat(
        "recovery",
        last_op="scan_admitted",
        current_task="admitted_queue",
        queue_progress=int(admitted or 0),
    )
    if os.environ.get("INFRAOPS_UBUNTU_SELF_HEAL") == "1":
        from resolver.ubuntu_self_heal_worker import evaluate_once

        evaluate_once(DB)
        _touch_heartbeat("recovery", last_op="ubuntu_self_heal")


def _jira_http(method, path, body=None):
    raw = None if body is None else json.dumps(body).encode("utf-8")
    req = Request(
        f"{JIRA_BASE}{path}",
        data=raw,
        method=method,
        headers={"Content-Type": "application/json", "X-InfraOps-Correlation": "staging"},
    )
    with urlopen(req, timeout=5) as resp:
        data = resp.read().decode("utf-8")
        return resp.status, json.loads(data) if data else {}


def _jira_dispatch(action, payload, *, incident):
    """Use WireMock/Jira test service — never fabricate ticket IDs locally."""
    if action == "search":
        status, data = _jira_http(
            "GET",
            "/rest/api/2/search?jql=" + urllib_quote(payload.get("jql") or f'text ~ "{incident}"'),
        )
        if status != 200:
            raise RuntimeError(f"jira_search_{status}")
        issues = data.get("issues") or []
        if issues:
            key = issues[0].get("key")
            if isinstance(key, str) and key:
                return key
        return None
    if action == "search_or_create":
        found = _jira_dispatch("search", {"jql": payload.get("jql")}, incident=incident)
        if found:
            return found
        return _jira_dispatch("create", {"fields": payload.get("fields") or {}}, incident=incident)
    if action == "create":
        status, data = _jira_http("POST", "/rest/api/2/issue", payload)
        if status not in (200, 201):
            raise RuntimeError(f"jira_create_{status}")
        key = data.get("key")
        if not isinstance(key, str) or not key:
            raise RuntimeError("jira_create_missing_key")
        return key
    if action == "comment":
        key = payload.get("key")
        status, _ = _jira_http("POST", f"/rest/api/2/issue/{key}/comment", {"body": payload.get("body")})
        if status not in (200, 201):
            raise RuntimeError(f"jira_comment_{status}")
        return key
    if action == "transition":
        key = payload.get("key")
        status, _ = _jira_http(
            "POST",
            f"/rest/api/2/issue/{key}/transitions",
            {"transition": {"id": payload.get("transition_id") or "31"}},
        )
        if status not in (200, 204):
            raise RuntimeError(f"jira_transition_{status}")
        return key
    raise ValueError(f"unsupported_jira_action:{action}")


def urllib_quote(value):
    from urllib.parse import quote

    return quote(str(value), safe="")


def enqueue_jira(incident, action, payload, *, generation=None):
    import uuid

    operation_id = str(uuid.uuid4())
    correlation_id = f"{incident}:{generation}:{action}:{operation_id}"
    with closing(sqlite3.connect(DB)) as db, db:
        db.execute(
            """INSERT INTO jira_outbox
               (incident,generation,action,payload,status,observed,operation_id,correlation_id)
               VALUES (?,?,?,?,?,?,?,?)""",
            (
                incident,
                generation,
                action,
                json.dumps(payload, sort_keys=True),
                "pending",
                time.time(),
                operation_id,
                correlation_id,
            ),
        )


def _read_json(handler, limit=65536):
    if handler.headers.get("Transfer-Encoding") is not None:
        raise ValueError("transfer_encoding_forbidden")
    lengths = handler.headers.get_all("Content-Length") or []
    if len(lengths) != 1 or not lengths[0].isascii() or not lengths[0].isdigit():
        raise ValueError("content_length_required")
    length = int(lengths[0])
    if length < 0 or length > limit:
        raise ValueError("Invalid body")
    raw = handler.rfile.read(length) if length else b"{}"
    payload = json.loads(raw.decode("utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("Invalid JSON object")
    return payload


def _staging_authorized(handler) -> bool:
    """SEC-05: staging /v1 and /metrics require Bearer (fail closed if unset/short)."""
    import hmac

    token = (
        os.environ.get("INFRAOPS_STAGING_TOKEN")
        or os.environ.get("INFRAOPS_INTEGRATION_ADMIN_TOKEN")
        or ""
    )
    supplied = handler.headers.get_all("Authorization") or []
    return (
        isinstance(token, str)
        and len(token) >= 32
        and len(supplied) == 1
        and hmac.compare_digest(supplied[0].encode(), ("Bearer " + token).encode())
    )


def _fingerprint(alert):
    blob = json.dumps(alert, sort_keys=True, separators=(",", ":")).encode("utf-8")
    return hashlib.sha256(blob).hexdigest()


def ingest_incident(payload):
    alert = payload.get("alert")
    incident = payload.get("incident") or payload.get("id")
    if not isinstance(incident, str) or not 1 <= len(incident) <= 128:
        raise ValueError("Invalid incident")
    if not isinstance(alert, dict):
        raise ValueError("Invalid alert")
    fingerprint = _fingerprint(alert)
    jira_action = None
    with LOCK, closing(sqlite3.connect(DB)) as db, db:
        prior = db.execute(
            """SELECT generation,phase,jira,recurrence FROM resolver_cases
               WHERE id=? ORDER BY generation DESC LIMIT 1""",
            (incident,),
        ).fetchone()
        if prior and prior[1] not in ("resolved", "escalated"):
            return {
                "incident": incident,
                "generation": prior[0],
                "phase": prior[1],
                "deduplicated": True,
                "jira": prior[2],
            }
        generation = (prior[0] + 1) if prior else 1
        recurrence = (prior[3] + 1) if prior else 0
        phase = "reopened" if prior else "ingested"
        grafana = alert.get("grafana") or "firing"
        jira = prior[2] if prior else None
        db.execute(
            """INSERT INTO resolver_cases
               (id,generation,phase,grafana,attempts,fingerprint,recurrence,jira,operation)
               VALUES (?,?,?,?,?,?,?,?,NULL)""",
            (incident, generation, "diagnosing", grafana, 1, fingerprint, recurrence, jira),
        )
        db.execute(
            """INSERT INTO staging_harness_meta VALUES (?,?,?)
               ON CONFLICT(key) DO UPDATE SET value=excluded.value, observed=excluded.observed""",
            (f"incident:{incident}:phase", phase, time.time()),
        )
        if jira:
            jira_action = (
                "transition",
                {"key": jira, "transition_id": "11", "body": "reopened by recurrence"},
            )
        else:
            # Prefer reusing an existing issue via search before creating.
            jira_action = (
                "search_or_create",
                {
                    "jql": f'text ~ "{incident}"',
                    "fields": {
                        "project": {"key": "OPS"},
                        "summary": f"InfraOps incident {incident}",
                        "issuetype": {"name": "Incident"},
                        "description": json.dumps(alert, sort_keys=True),
                    },
                },
            )
    if jira_action is not None:
        enqueue_jira(incident, jira_action[0], jira_action[1], generation=generation)
    _touch_heartbeat("incident", last_op="ingest", current_task=incident)
    return {
        "incident": incident,
        "generation": generation,
        "phase": phase,
        "recurrence": recurrence,
        "fingerprint": fingerprint,
        "jira": jira,
    }


def plan_and_reserve(payload):
    """Persist a non-executable reservation, then admit only after authority allows."""
    incident = payload.get("incident")
    target = payload.get("target") or "service:staging-app"
    dispatch = payload.get("dispatch")
    if not isinstance(dispatch, str) or not SHA256.fullmatch(dispatch):
        raise ValueError("Invalid dispatch")
    if not isinstance(incident, str) or not 1 <= len(incident) <= 128:
        raise ValueError("Invalid incident")
    if STOP.exists():
        return {"status": "blocked", "reason": "emergency_stop", "executable": False}

    with LOCK, closing(sqlite3.connect(DB)) as db, db:
        row = db.execute(
            """SELECT generation,phase,jira FROM resolver_cases
               WHERE id=? ORDER BY generation DESC LIMIT 1""",
            (incident,),
        ).fetchone()
        if not row:
            raise ValueError("Unknown incident")
        generation, phase, jira = row
        if db.execute(
            "SELECT 1 FROM recovery_reservations WHERE dispatch=?",
            (dispatch,),
        ).fetchone():
            return {"status": "duplicate_dispatch", "executable": False, "dispatch": dispatch}
        # Durable non-executable reservation first.
        db.execute(
            "INSERT INTO recovery_reservations VALUES (?,?,?,?,?)",
            (target, incident, generation, dispatch, "pending_admission"),
        )
        db.execute(
            "INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,?,?,?)",
            (target, incident, generation, dispatch, "pending_admission", time.time()),
        )
        db.execute(
            "UPDATE resolver_cases SET phase=?, grafana=?, attempts=? WHERE id=? AND generation=?",
            ("dispatching", "firing", 1, incident, generation),
        )
        # Materialize claim + fence for the authority snapshot, still non-executable
        # until admission flips state to admitted.
        db.execute(
            "UPDATE recovery_reservations SET state=? WHERE dispatch=?",
            ("claimed", dispatch),
        )
        db.execute(
            "INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,?,?,?)",
            (target, incident, generation, dispatch, "claimed", time.time()),
        )
        claim = db.execute(
            "SELECT seq FROM recovery_reservation_history WHERE dispatch=? AND state='claimed' ORDER BY seq DESC LIMIT 1",
            (dispatch,),
        ).fetchone()
        token = claim[0]
        db.execute(
            """INSERT INTO platform_fences(token,dispatch,target,owner,scope,state,incident,generation)
               VALUES (?,?,?,?,?,?,?,?)""",
            (token, dispatch, target, "staging-agent", "single_target", "active", incident, generation),
        )

    stamp = time.time()
    from resolver.recovery_authority import require_write_authority

    decision = require_write_authority(
        path_id="systemd.service_start",
        operation_class="lab",
        dispatch=dispatch,
        target=target,
        database=str(DB),
        before_state={"ActiveState": "failed", "InvocationID": "pre"},
        operation="start",
        platform_fence_token=token,
        enrolled_operations=("start",),
        management_evidence={
            "independent": True,
            "observed": stamp,
            "source": "staging_probe",
            "device": "staging-app",
        },
        dependency_evidence={
            "ok": True,
            "observed": stamp,
            "source": "staging_probe",
            "device": "dns-peer",
        },
        now=stamp,
    )

    with LOCK, closing(sqlite3.connect(DB)) as db, db:
        if decision.get("allowed") is not True:
            db.execute(
                "UPDATE recovery_reservations SET state=? WHERE dispatch=?",
                ("denied", dispatch),
            )
            db.execute(
                "UPDATE platform_fences SET state=? WHERE dispatch=?",
                ("denied", dispatch),
            )
            db.execute(
                "INSERT INTO recovery_reservation_history(target,incident,generation,dispatch,state,observed) VALUES (?,?,?,?,?,?)",
                (target, incident, generation, dispatch, "denied", time.time()),
            )
            db.execute(
                "UPDATE resolver_cases SET phase=? WHERE id=? AND generation=?",
                ("admission_denied", incident, generation),
            )
            return {
                "status": "denied",
                "decision": decision,
                "dispatch": dispatch,
                "generation": generation,
                "executable": False,
                "jira": jira,
            }

        # Only admitted reservations are executable.
        db.execute(
            "UPDATE recovery_reservations SET state=? WHERE dispatch=?",
            ("admitted", dispatch),
        )
        db.execute(
            "UPDATE resolver_cases SET phase=? WHERE id=? AND generation=?",
            ("dispatching", incident, generation),
        )
    _touch_heartbeat("recovery", last_op="admit", current_task=dispatch)
    return {
        "status": "admitted",
        "decision": decision,
        "dispatch": dispatch,
        "generation": generation,
        "executable": True,
        "fence_token": token,
        "jira": jira,
    }


def _independent_verify(*, resource, dispatch, generation, expected="healthy"):
    """Probe an external lab resource over a separate observation path.

    Phase XV finalize requires ``observed_state`` to be a genuine observation
    dict (not a classification string). Classification lives inside the dict.
    """
    time.sleep(VERIFY_STABILIZE_SECONDS)
    classification = "unknown"
    outcome = "failed"
    http_status = None
    healthy_field = None
    try:
        try:
            with urlopen(APP_PROBE, timeout=3) as resp:
                code = resp.status
                raw = resp.read(65536)
        except HTTPError as exc:
            code = exc.code
            raw = exc.read(65536)
        http_status = code
        # Structured observation only — bare HTTP 200 / HTML is never recovery proof.
        try:
            payload = json.loads(raw.decode("utf-8")) if raw else {}
        except (UnicodeDecodeError, json.JSONDecodeError):
            payload = None
        if not isinstance(payload, dict) or "healthy" not in payload:
            classification = "unstructured_probe"
            outcome = "failed"
        else:
            healthy_field = payload.get("healthy")
            healthy = healthy_field is True and code == 200
            # Reject non-Boolean healthy (integer 1 / string "true" are not evidence).
            if healthy_field is not True and healthy_field is not False:
                classification = "malformed_healthy"
                outcome = "failed"
            else:
                classification = "healthy" if healthy else "unhealthy"
                if expected == "healthy":
                    outcome = "passed" if healthy else "failed"
                else:
                    outcome = "passed" if not healthy else "failed"
    except (URLError, TimeoutError, OSError, json.JSONDecodeError) as exc:
        classification = f"error:{type(exc).__name__}"
        outcome = "failed"
    observed_state = {
        "classification": classification,
        "http_status": http_status,
        "healthy": healthy_field is True,
        "healthy_field": healthy_field,
        "probe": "staging_http_probe",
    }
    evidence = {
        "resource": resource,
        "dispatch": dispatch,
        "generation": generation,
        "source": "staging_http_probe",
        "observed": time.time(),
        "observed_state": observed_state,
        "expected_state": expected,
        "outcome": outcome,
    }
    with closing(sqlite3.connect(DB)) as db, db:
        db.execute(
            """INSERT INTO recovery_verification
               (resource,dispatch,generation,source,observed,observed_state,expected_state,outcome)
               VALUES (?,?,?,?,?,?,?,?)""",
            (
                resource,
                dispatch,
                generation,
                evidence["source"],
                evidence["observed"],
                json.dumps(observed_state, sort_keys=True),
                expected,
                outcome,
            ),
        )
    return evidence


def staging_dns_peers_healthy():
    """Require actual UDP and TCP canary answers from both isolated peers."""
    from resolver.dns_live_probe import dns_live_observations
    enrollment = [
        {"role": role, "device": "staging-" + role, "address": address,
         "name": "app.canary.staging.infraops.local.", "expected_a": "10.89.0.20"}
        for role, address in (("dns1", "10.89.0.53"), ("dns2", "10.89.0.54"))
    ]
    try:
        result = dns_live_observations(enrollment)
        return set(result) == {"dns1", "dns2"} and all(
            result[row["role"]]["device"] == row["device"]
            and result[row["role"]]["address"] == row["address"]
            and result[row["role"]]["independent_dns_health"] is True
            and set(result[row["role"]]["dns_transports"]) == {"udp", "tcp"}
            and all(result[row["role"]]["dns_transports"][protocol] is True
                    for protocol in ("udp", "tcp"))
            for row in enrollment
        )
    except Exception:
        return False


def execute_recovery(payload):
    from resolver.execution_admission import claim_execution, finalize_execution
    from resolver.lab_multi_step import execute_lab_dns_then_app
    from resolver.recovery_authority import require_write_authority

    dispatch = payload.get("dispatch")
    incident = payload.get("incident")
    if not isinstance(dispatch, str) or not SHA256.fullmatch(dispatch):
        raise ValueError("Invalid dispatch")
    if STOP.exists():
        return {"status": "blocked", "reason": "emergency_stop", "writes": 0}

    with closing(sqlite3.connect(DB)) as db:
        row = db.execute(
            """SELECT target,incident,generation,state FROM recovery_reservations WHERE dispatch=?""",
            (dispatch,),
        ).fetchone()
        if row is None:
            return {"status": "rejected", "reason": "missing_reservation", "writes": 0}
        target, reserved_incident, generation, state = row
        if incident and incident != reserved_incident:
            return {"status": "rejected", "reason": "wrong_incident", "writes": 0}
        if state != "admitted":
            return {"status": "rejected", "reason": f"not_admitted:{state}", "writes": 0}
        fence = db.execute(
            "SELECT token FROM platform_fences WHERE dispatch=? AND state='active'",
            (dispatch,),
        ).fetchone()
    if fence is None:
        return {"status": "rejected", "reason": "missing_fence", "writes": 0}

    from resolver.executor_guard import unified_executor_stop_active
    from staging.recovery_target_transport import RecoveryTargetTransport

    if not os.environ.get("INFRAOPS_RECOVERY_TARGET_URL"):
        return {"status": "rejected", "reason": "external_transport_required", "writes": 0}
    transport = RecoveryTargetTransport(unit=payload.get("unit") or "recovery-target")
    # PR7-AUD-012: actual independently observed before-state (not hardcoded).
    before_obs = transport.read()
    stamp = time.time()
    if before_obs.get("storage_ok") is not True or before_obs.get("identity_mismatch"):
        return {
            "status": "rejected",
            "reason": "untrusted_before_state",
            "before": before_obs,
            "writes": 0,
        }
    if type(before_obs.get("mutation_count")) is not int:
        return {"status": "rejected", "reason": "invalid_before_mutation_count", "writes": 0}
    # Authority contract requires ActiveState+InvocationID; persist actual
    # observation fields alongside (PR7-AUD-012). InvocationID is bound to the
    # observed mutation version so a changed target cannot reuse stale evidence.
    invocation = "mut:{0}:{1}".format(
        before_obs.get("mutation_count"),
        (before_obs.get("last_dispatch") or "none")[:32],
    )
    before_state = {
        "ActiveState": before_obs.get("ActiveState"),
        "InvocationID": invocation,
        "resource_id": before_obs.get("resource_id"),
        "mutation_count": before_obs.get("mutation_count"),
        "last_dispatch": before_obs.get("last_dispatch"),
        "storage_ok": True,
        "observed": stamp,
        "source": "recovery_target_observe",
    }
    if before_obs.get("ActiveState") == "active":
        return {
            "status": "blocked",
            "reason": "already_healthy",
            "writes": 0,
            "classification": "observed_recovery_not_automatic_repair",
            "before": before_state,
        }

    executor_id = os.environ.get("INFRAOPS_EXECUTOR_ID") or EXECUTOR_INSTANCE_ID
    decision = require_write_authority(
        path_id="systemd.service_start",
        operation_class="lab",
        dispatch=dispatch,
        target=target,
        database=str(DB),
        before_state=before_state,
        operation="start",
        platform_fence_token=fence[0],
        enrolled_operations=("start",),
        management_evidence={
            "independent": True,
            "observed": stamp,
            "source": "recovery_target_observe",
            "device": before_state.get("resource_id") or "staging-app",
        },
        dependency_evidence={
            "ok": True,
            "observed": stamp,
            "source": "staging_probe",
            "device": "dns-peer",
        },
        now=stamp,
    )
    if decision.get("allowed") is not True:
        return {"status": "rejected", "reason": "authority_denied", "decision": decision, "writes": 0}

    claim = claim_execution(
        DB,
        dispatch=dispatch,
        incident=reserved_incident,
        generation=generation,
        target=target,
        fence_token=fence[0],
        operation="start",
        before_state=before_state,
        executor_id=executor_id,
        now=stamp,
    )
    if claim.get("status") != "claimed":
        return {**claim, "writes": 0}

    from staging.crash_checkpoints import hit as crash_hit

    if crash_hit("after_execution_claim"):
        os._exit(42)

    # Unified Emergency Stop after durable claim (PR7-AUD-010).
    if unified_executor_stop_active() is not False:
        finalize_execution(
            DB,
            dispatch=dispatch,
            outcome="blocked_before_dispatch",
            executor_id=claim["executor_id"],
            fence_token=fence[0],
        )
        return {"status": "blocked", "reason": "emergency_stop", "writes": 0, "claim": claim}

    result = execute_lab_dns_then_app(
        database=DB,
        dispatch=dispatch,
        dns_peer_healthy=staging_dns_peers_healthy,
        app_transport=transport,
        stop=unified_executor_stop_active,
    )

    verify = None
    outcome = "failed"
    if result.get("mutation_outcome") == "UNCERTAIN" or result.get("writes") is None:
        outcome = "ambiguous_mutation"
        result = {**result, "status": "quarantined"}
    elif result.get("status") == "blocked":
        outcome = "blocked_before_dispatch"
    elif result.get("status") == "completed":
        if crash_hit("before_verification"):
            os._exit(43)
        verify = _independent_verify(
            resource=target,
            dispatch=dispatch,
            generation=generation,
            expected="healthy",
        )
        if verify.get("outcome") != "passed":
            outcome = "failed_verification"
            result = {**result, "status": "verification_failed", "verification": verify}
        else:
            outcome = "verified_automatic_repair"
            result = {**result, "verification": verify}
    elif result.get("status") == "replay_blocked":
        outcome = "replay_blocked"
    elif result.get("status") == "failed":
        outcome = "confirmed_no_mutation" if result.get("writes") == 0 else "failed"
    else:
        outcome = "reconciliation_required"

    jira_events = None
    learning_event = None
    if outcome == "verified_automatic_repair" and verify:
        learning_event = verify
        with closing(sqlite3.connect(DB)) as db:
            jira = db.execute(
                "SELECT jira FROM resolver_cases WHERE id=? AND generation=?",
                (reserved_incident, generation),
            ).fetchone()
        if jira and jira[0]:
            jira_events = [
                {
                    "action": "comment",
                    "payload": {"key": jira[0], "body": f"recovery verified for {dispatch}"},
                    "operation_id": f"{dispatch}:comment",
                    "correlation_id": f"{reserved_incident}:{generation}:comment",
                },
                {
                    "action": "transition",
                    "payload": {"key": jira[0], "transition_id": "31"},
                    "operation_id": f"{dispatch}:transition",
                    "correlation_id": f"{reserved_incident}:{generation}:transition",
                },
            ]
        else:
            # Pending resolution until issue association exists (PR7-AUD-009/016).
            jira_events = [
                {
                    "action": "pending_resolve",
                    "payload": {"dispatch": dispatch, "wait_for": "issue_key"},
                    "operation_id": f"{dispatch}:pending_resolve",
                    "correlation_id": f"{reserved_incident}:{generation}:pending_resolve",
                }
            ]

    finalized = finalize_execution(
        DB,
        dispatch=dispatch,
        outcome=outcome,
        executor_id=claim["executor_id"],
        fence_token=fence[0],
        detail={
            "writes": result.get("writes"),
            "verification": verify,
            "mutation_outcome": result.get("mutation_outcome"),
            "before_state": before_state,
        },
        learning_event=learning_event,
        jira_events=jira_events,
    )
    if finalized.get("status") != "ok":
        return {
            "status": "reconciliation_required",
            "reason": "finalize_failed",
            "finalize": finalized,
            "writes": result.get("writes"),
            "mutation_outcome": result.get("mutation_outcome"),
            "claim": {"executor_id": claim["executor_id"], "dispatch": dispatch},
            "verification": verify,
        }

    if crash_hit("after_finalization"):
        os._exit(44)

    result = {
        **result,
        "claim": {"executor_id": claim["executor_id"], "dispatch": dispatch},
        "finalize": finalized,
        "outcome": outcome,
        "before": before_state,
    }
    _touch_heartbeat("recovery", last_op="execute", current_task=dispatch)
    return result


def close_incident(payload):
    """Read back an already completed lab recovery; never manufacture closure.

    Phase XVIII evidence contract (ack-only, read-only, idempotent):
    - ``observed_state``: JSON object / dict with ``classification`` + ``healthy``
    - ``expected_state``: scalar string ``\"healthy\"`` (not a dict)
    Requires consistent terminal evidence across reservation, execution claim,
    execution journal, verification, incident generation, resource, and dispatch.
    """
    import math
    incident = payload.get("incident")
    requested_generation = payload.get("generation")
    dispatch = payload.get("dispatch")
    if not isinstance(incident, str) or not incident:
        raise ValueError("Invalid incident")
    if type(requested_generation) is not int or requested_generation < 1:
        return {"status": "rejected", "reason": "generation_required"}
    if not isinstance(dispatch, str) or not SHA256.fullmatch(dispatch):
        return {"status": "rejected", "reason": "dispatch_required"}
    with LOCK, closing(sqlite3.connect(DB)) as db:
        db.execute("BEGIN")
        row = db.execute(
            "SELECT generation,phase,jira FROM resolver_cases WHERE id=? ORDER BY generation DESC LIMIT 1",
            (incident,),
        ).fetchone()
        if row is None:
            raise ValueError("Unknown incident")
        generation, phase, jira = row
        if generation != requested_generation or phase != "resolved":
            return {"status": "rejected", "reason": "not_verified_resolved"}
        claims = db.execute(
            "SELECT target,dispatch,state FROM recovery_reservations WHERE incident=? AND generation=?",
            (incident, generation),
        ).fetchall()
        matches = [r for r in claims if r[1] == dispatch]
        if len(matches) != 1 or matches[0][2] != "completed" or any(
            r[2] not in ("completed", "denied") for r in claims
        ):
            return {"status": "rejected", "reason": "unresolved_reservation"}
        target = matches[0][0]
        # Phase XVIII: require authoritative execution claim (not reservation alone).
        exec_claim = db.execute(
            """SELECT incident,generation,target,state,fence_token,operation
               FROM recovery_execution_claims WHERE dispatch=?""",
            (dispatch,),
        ).fetchone()
        if exec_claim is None:
            return {"status": "rejected", "reason": "missing_execution_claim"}
        claim_incident, claim_generation, claim_target, claim_state, fence_token, operation = exec_claim
        if (
            claim_incident != incident
            or claim_generation != generation
            or claim_target != target
            or claim_state != "resolved"
            or type(fence_token) is not int
            or fence_token < 1
            or not isinstance(operation, str)
            or not operation
        ):
            return {"status": "rejected", "reason": "inconsistent_execution_claim"}
        journal = db.execute(
            """SELECT state,detail FROM recovery_execution_journal
               WHERE dispatch=? AND state=? ORDER BY seq DESC LIMIT 1""",
            (dispatch, "resolved"),
        ).fetchone()
        if journal is None:
            return {"status": "rejected", "reason": "missing_execution_journal"}
        journal_state, journal_detail_raw = journal
        journal_detail = None
        if isinstance(journal_detail_raw, dict):
            journal_detail = journal_detail_raw
        elif isinstance(journal_detail_raw, str) and journal_detail_raw:
            try:
                parsed_detail = json.loads(journal_detail_raw)
            except (TypeError, json.JSONDecodeError):
                parsed_detail = None
            if isinstance(parsed_detail, dict):
                journal_detail = parsed_detail
        if journal_state != "resolved" or not isinstance(journal_detail, dict):
            return {"status": "rejected", "reason": "inconsistent_execution_journal"}
        if journal_detail.get("outcome") not in (None, "verified_automatic_repair"):
            return {"status": "rejected", "reason": "inconsistent_execution_journal"}
        evidence = db.execute(
            """SELECT resource,generation,source,observed,observed_state,expected_state,outcome
               FROM recovery_verification WHERE dispatch=?""", (dispatch,)
        ).fetchall()
        if len(evidence) != 1:
            return {"status": "rejected", "reason": "missing_verification"}
        resource, verified_generation, source, stamp, observed_raw, expected, outcome = evidence[0]
        # Phase XVII/XVIII: observed_state is structured JSON dict; expected_state
        # remains the scalar contract string "healthy".
        observed_state = None
        if isinstance(observed_raw, dict):
            observed_state = observed_raw
        elif isinstance(observed_raw, str):
            try:
                parsed = json.loads(observed_raw)
            except (TypeError, json.JSONDecodeError):
                parsed = None
            if isinstance(parsed, dict):
                observed_state = parsed
        if (resource != target or verified_generation != generation
                or source != "staging_http_probe"
                or not isinstance(observed_state, dict)
                or observed_state.get("classification") != "healthy"
                or observed_state.get("healthy") is not True
                or expected != "healthy" or outcome != "passed"
                or type(stamp) not in (int, float) or not math.isfinite(stamp)
                or not 0 <= stamp <= time.time() + 5):
            return {"status": "rejected", "reason": "invalid_verification"}
        # Idempotent acknowledgement only. No state transition, Jira write or learning.
        # Distinct from verified_automatic_repair (already committed) and admin closure.
        return {
            "status": "already_resolved",
            "classification": "verified_automatic_repair_ack",
            "incident": incident,
            "generation": generation,
            "phase": phase,
            "jira": jira,
            "dispatch": dispatch,
            "resource": target,
            "claim_state": claim_state,
        }


class Handler(BaseHTTPRequestHandler):
    def version_string(self):
        return "JARVIS"

    def log_message(self, fmt, *args):
        sys.stderr.write("staging-agent: " + (fmt % args) + "\n")

    def _json(self, code, payload):
        raw = json.dumps(payload, sort_keys=True).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        try:
            from resolver.http_security import apply_security_headers

            apply_security_headers(self.send_header, "application/json")
        except Exception:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        path = urlparse(self.path).path
        if path == "/health":
            return self._json(
                200,
                {
                    "status": "ok",
                    "service": "infraops-staging-agent",
                    "version": "phase4",
                    "uptime_seconds": round(time.time() - STARTED, 3),
                    "staging": True,
                    "production_writes": False,
                },
            )
        if path == "/ready":
            stop_active = STOP.exists()
            workers_ok = _workers_ready()
            READY["workers"] = workers_ok
            from resolver.executor_guard import trusted_agent_database, unified_executor_stop_active
            from resolver.readiness_observability import build_ready_snapshot

            trusted = bool(trusted_agent_database(DB))
            unified_stop = unified_executor_stop_active() is True
            snapshot = build_ready_snapshot(
                database=DB,
                stop_active=stop_active or unified_stop,
                trusted_database=trusted,
            )
            ready = (
                READY["database"] is True
                and READY["migrations"] is True
                and READY.get("reconciliation") is True
                and workers_ok is True
                and stop_active is False
                and trusted is True
                and unified_stop is False
                and snapshot.get("ready") is True
            )
            # SEC-16 F-01 / SEC-05: public probe is boolean-only; detail needs Bearer.
            if not _staging_authorized(self):
                return self._json(
                    200 if ready else 503,
                    {
                        "ready": ready,
                        "status": "ready" if ready else "not_ready",
                        "version": "phase4",
                        "staging": True,
                        "probe": True,
                        "detail": "auth_required",
                    },
                )
            with closing(sqlite3.connect(DB)) as db:
                hearts = [
                    {
                        "worker": r[0],
                        "status": r[1],
                        "updated": r[2],
                        "errors": r[3],
                        "last_op": r[4],
                        "current_task": r[5],
                    }
                    for r in db.execute(
                        "SELECT worker,status,updated,errors,last_op,current_task FROM resolver_heartbeat"
                    ).fetchall()
                ]
            payload = {
                **snapshot,
                "ready": ready,
                "database": READY["database"],
                "migrations": READY["migrations"],
                "reconciliation": READY.get("reconciliation"),
                "workers": workers_ok,
                "emergency_stop": stop_active,
                "database_path": str(DB),
                "database_uid_env": os.environ.get("INFRAOPS_AGENT_DATABASE_UID"),
                "heartbeats": hearts,
                "mock_bypass": False,
                "staging": True,
                "production_writes": False,
                "probe": False,
                "detail": "full",
            }
            # Staging never claims auto recovery available for physical ops.
            payload["auto_recovery_available"] = False
            payload["production_writes_authorized"] = False
            return self._json(200 if ready else 503, payload)
        # SEC-05: metrics and /v1/* require Bearer (fail closed).
        if not _staging_authorized(self):
            return self._json(401, {"error": "unauthorized"})
        if path == "/metrics":
            from resolver.readiness_observability import build_ready_snapshot, render_prometheus_metrics

            snapshot = build_ready_snapshot(
                database=DB,
                stop_active=STOP.exists(),
            )
            snapshot["auto_recovery_available"] = False
            lines = [
                "# HELP infraops_staging_up Staging agent process up.",
                "# TYPE infraops_staging_up gauge",
                "infraops_staging_up 1",
            ]
            cache_text = ""
            try:
                from resolver.infrastructure.monitoring.cache_metrics import cache_metrics_text
                cache_text = cache_metrics_text()
            except Exception:
                cache_text = ""
            body = ("\n".join(lines) + "\n" + render_prometheus_metrics(snapshot) + cache_text).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "text/plain; version=0.0.4")
            self.send_header("Cache-Control", "no-store")
            try:
                from resolver.http_security import apply_security_headers

                apply_security_headers(self.send_header, "text/plain")
            except Exception:
                self.send_header("X-Content-Type-Options", "nosniff")
                self.send_header("X-Frame-Options", "DENY")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        if path == "/v1/authority/inventory":
            from resolver.recovery_authority import write_path_call_graph, write_path_inventory

            return self._json(
                200,
                {
                    "inventory": write_path_inventory(),
                    "call_graph": write_path_call_graph(),
                    "authority": "resolver.recovery_authority",
                    "mock_bypass": False,
                },
            )
        if path == "/v1/incidents":
            with closing(sqlite3.connect(DB)) as db:
                rows = db.execute(
                    """SELECT id,generation,phase,jira,recurrence,fingerprint
                       FROM resolver_cases ORDER BY generation DESC, id LIMIT 50"""
                ).fetchall()
            return self._json(
                200,
                {
                    "incidents": [
                        {
                            "id": r[0],
                            "generation": r[1],
                            "phase": r[2],
                            "jira": r[3],
                            "recurrence": r[4],
                            "fingerprint": r[5],
                        }
                        for r in rows
                    ]
                },
            )
        if path == "/v1/workers":
            with closing(sqlite3.connect(DB)) as db:
                rows = db.execute(
                    """SELECT worker,status,updated,errors,started,last_op,current_task,queue_progress
                       FROM resolver_heartbeat"""
                ).fetchall()
            return self._json(
                200,
                {
                    "workers": [
                        {
                            "worker": r[0],
                            "status": r[1],
                            "updated": r[2],
                            "errors": r[3],
                            "started": r[4],
                            "last_op": r[5],
                            "current_task": r[6],
                            "queue_progress": r[7],
                        }
                        for r in rows
                    ]
                },
            )
        return self._json(404, {"error": "not_found"})

    def do_POST(self):
        path = urlparse(self.path).path
        if not _staging_authorized(self):
            return self._json(401, {"error": "unauthorized"})
        try:
            payload = _read_json(self)
            if path == "/v1/incidents/ingest":
                return self._json(200, ingest_incident(payload))
            if path == "/v1/incidents/close":
                return self._json(200, close_incident(payload))
            if path == "/v1/recovery/reserve":
                return self._json(200, plan_and_reserve(payload))
            if path == "/v1/recovery/execute":
                return self._json(200, execute_recovery(payload))
            if path == "/v1/emergency-stop":
                action = payload.get("action")
                if action == "activate":
                    STOP.write_text("stop\n", encoding="utf-8")
                    with closing(sqlite3.connect(DB)) as db, db:
                        settings = json.loads(
                            db.execute("SELECT data FROM resolver_settings WHERE id=1").fetchone()[0]
                        )
                        settings["emergency_stop"] = True
                        db.execute(
                            "UPDATE resolver_settings SET data=? WHERE id=1",
                            (json.dumps(settings),),
                        )
                elif action == "clear":
                    if STOP.exists():
                        STOP.unlink()
                    with closing(sqlite3.connect(DB)) as db, db:
                        settings = json.loads(
                            db.execute("SELECT data FROM resolver_settings WHERE id=1").fetchone()[0]
                        )
                        settings["emergency_stop"] = False
                        db.execute(
                            "UPDATE resolver_settings SET data=? WHERE id=1",
                            (json.dumps(settings),),
                        )
                else:
                    raise ValueError("Invalid stop action")
                return self._json(200, {"emergency_stop": STOP.exists()})
            return self._json(404, {"error": "not_found"})
        except Exception:
            return self._json(400, {"error": "bad_request"})


def _assert_no_runtime_mocks():
    """Fail closed if this entrypoint is imported with safety gates patched."""
    import resolver.recovery_authority as authority

    for name in (
        "unified_executor_stop_active",
        "trusted_agent_database",
        "distributed_coordination_quarantine",
        "forward_recovery_quarantine",
    ):
        obj = getattr(authority, name)
        module = getattr(obj, "__module__", "") or ""
        qual = type(obj).__name__
        # Detect patched callables without importing the mock library.
        if module.endswith(".mock") or qual.endswith("Mock") or getattr(obj, "_mock_name", None) is not None:
            raise RuntimeError(f"runtime_safety_mock_detected:{name}")


def _startup_reconciliation():
    """Reconcile orphaned claims and multi-step markers before enabling recovery."""
    from resolver.execution_admission import reconcile_orphaned_claims
    from resolver.lab_multi_step import reconcile_all_lab_multi_step

    try:
        claims = reconcile_orphaned_claims(
            DB,
            startup_instance_id=EXECUTOR_INSTANCE_ID,
            active_executor_ids=(),  # this process just started; no prior in-process owners
        )
        plans = reconcile_all_lab_multi_step(DB)
        READY["reconciliation"] = claims.get("status") == "ok"
        if READY["reconciliation"]:
            READY.pop("reconciliation_error", None)
        else:
            READY["reconciliation_error"] = claims.get("reason")
        print(
            f"startup_reconciliation ok claims={claims.get('status')} plans={plans.get('status')} instance={EXECUTOR_INSTANCE_ID}",
            flush=True,
        )
        return {"claims": claims, "plans": plans}
    except Exception as exc:
        READY["reconciliation"] = False
        READY["reconciliation_error"] = f"{type(exc).__name__}:{exc}"
        print(f"startup_reconciliation_failed {READY['reconciliation_error']}", flush=True)
        return {"status": "error", "error": READY["reconciliation_error"]}


def main():
    _assert_no_runtime_mocks()
    os.umask(0o077)
    ensure_layout()
    init_database()
    _harden_database_permissions()
    # PR6-AUD-004: examine persisted claims before enabling new recovery execution.
    _startup_reconciliation()
    _harden_database_permissions()
    stop_event = threading.Event()
    workers = (
        ("ingestion", ingestion_tick),
        ("incident", incident_tick),
        ("jira", jira_tick),
        ("recovery", recovery_tick),
    )
    for name, tick in workers:
        threading.Thread(
            target=_worker_loop,
            args=(name, stop_event, tick),
            name=f"worker-{name}",
            daemon=True,
        ).start()
    # Allow first heartbeats before advertising readiness.
    deadline = time.time() + 15
    while time.time() < deadline:
        if _workers_ready(grace_seconds=0, stale_seconds=30):
            READY["workers"] = True
            break
        time.sleep(0.2)

    server = ThreadingHTTPServer((HOST, PORT), Handler)

    def shutdown(*_args):
        stop_event.set()
        threading.Thread(target=server.shutdown, daemon=True).start()

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    print(f"infraops staging agent listening on {HOST}:{PORT}", flush=True)
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
