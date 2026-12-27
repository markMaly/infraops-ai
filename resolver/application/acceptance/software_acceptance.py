"""Software acceptance orchestration (hermetic, registries empty).

Canonical location: ``resolver.application.acceptance.software_acceptance``.
Prefer ``resolver.runtime_acceptance`` for short imports.

Implements remaining software surfaces without filling PRODUCTION_* or
performing NUC/physical writes.
"""
from __future__ import annotations

from contextlib import closing
import hashlib
import json
import os
import sqlite3
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Callable
from urllib import error, request

from resolver import enrollment_lifecycle as enroll
from resolver import mode1_runtime_registration as mode1
from resolver.infrastructure.transports import dns_peer as dns_tx
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS


def production_registries_empty() -> bool:
    return PRODUCTION_ROLLBACK_ADAPTERS == {} and PRODUCTION_MULTI_STEP_PLANS == {}


def assert_production_registries_empty() -> None:
    if not production_registries_empty():
        raise RuntimeError("production_registries_must_remain_empty")


def hash_generated_artifact(content: str | bytes) -> str:
    raw = content.encode() if isinstance(content, str) else content
    return hashlib.sha256(raw).hexdigest()


def bind_enrollment_to_generated_artifacts(
    *,
    enrollment_database: str | Path,
    acceptance_template: dict,
    agent_src: str | bytes,
    executor_src: str | bytes,
    expected_release_commit_sha: str,
    expected_device_id: str,
    expected_resource_id: str,
    expected_operation: str,
    expected_contract_version: str = "v1",
    acceptance_path: str | Path | None = None,
) -> dict:
    """Enroll using SHA-256 of generated agent+executor bytes (not caller-chosen digests)."""
    assert_production_registries_empty()
    agent_hash = hash_generated_artifact(agent_src)
    executor_hash = hash_generated_artifact(executor_src)
    if agent_hash == executor_hash:
        return {
            "enrolled": False,
            "status": "rejected",
            "reason": "agent_executor_hash_collision",
            "production_registries_empty": True,
        }
    # Bind enrollment to the executor artifact that performs the mutation.
    artifact = executor_hash
    payload = dict(acceptance_template)
    payload["artifact_sha256"] = artifact
    payload["release_commit_sha"] = expected_release_commit_sha
    payload["device_id"] = expected_device_id
    payload["resource_id"] = expected_resource_id
    payload["operation"] = expected_operation
    payload["contract_version"] = expected_contract_version
    payload["generated_artifacts"] = {
        "agent_sha256": agent_hash,
        "executor_sha256": executor_hash,
        "bound_artifact_sha256": artifact,
    }
    if acceptance_path is None:
        raise ValueError("acceptance_path_required")
    path = Path(acceptance_path)
    path.write_text(json.dumps(payload), encoding="utf-8")
    os.chmod(path, 0o600)
    result = mode1.register_isolated_software_operation(
        enrollment_database=enrollment_database,
        acceptance_path=path,
        expected_release_commit_sha=expected_release_commit_sha,
        expected_artifact_sha256=artifact,
        expected_device_id=expected_device_id,
        expected_resource_id=expected_resource_id,
        expected_operation=expected_operation,
        expected_contract_version=expected_contract_version,
    )
    assert_production_registries_empty()
    return {
        **result,
        "agent_sha256": agent_hash,
        "executor_sha256": executor_hash,
        "bound_artifact_sha256": artifact,
        "production_registries_empty": True,
    }


class MutationJournal:
    """Crash-safe single-flight journal: at most one external mutation per dispatch."""

    def __init__(self, path: str | Path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                """CREATE TABLE IF NOT EXISTS mutation_journal(
                    dispatch TEXT PRIMARY KEY,
                    state TEXT NOT NULL,
                    outcome TEXT,
                    observed REAL NOT NULL
                )"""
            )
            db.commit()
        os.chmod(self.path, 0o600)

    def begin(self, dispatch: str) -> dict:
        now = time.time()
        with closing(sqlite3.connect(self.path)) as db, db:
            row = db.execute(
                "SELECT state, outcome FROM mutation_journal WHERE dispatch=?",
                (dispatch,),
            ).fetchone()
            if row is not None:
                return {
                    "allowed": False,
                    "reason": "duplicate_mutation_blocked",
                    "prior_state": row[0],
                    "prior_outcome": row[1],
                }
            try:
                db.execute(
                    "INSERT INTO mutation_journal(dispatch,state,outcome,observed) VALUES (?,?,?,?)",
                    (dispatch, "executing", None, now),
                )
                db.commit()
            except sqlite3.IntegrityError:
                return {"allowed": False, "reason": "duplicate_mutation_blocked"}
        return {"allowed": True, "reason": "ok"}

    def complete(self, dispatch: str, outcome: str) -> None:
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(
                "UPDATE mutation_journal SET state='completed', outcome=?, observed=? WHERE dispatch=?",
                (outcome, time.time(), dispatch),
            )
            db.commit()

    def count(self) -> int:
        with closing(sqlite3.connect(self.path)) as db, db:
            row = db.execute(
                "SELECT COUNT(*) FROM mutation_journal WHERE state='completed'"
            ).fetchone()
        return int(row[0] if row else 0)


class IsolatedExternalApp:
    """Real HTTP external application with durable health + mutation counter."""

    def __init__(self, host: str = "127.0.0.1"):
        self.host = host
        self.port: int | None = None
        self._healthy = False
        self.mutation_count = 0
        self.rollback_count = 0
        self._lock = threading.Lock()
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                return

            def do_GET(self):
                if self.path == "/health":
                    body = b"ok" if parent._healthy else b"down"
                    code = 200 if parent._healthy else 503
                elif self.path == "/metrics":
                    body = (
                        f"mutations {parent.mutation_count}\n"
                        f"rollbacks {parent.rollback_count}\n"
                    ).encode()
                    code = 200
                else:
                    body = b"missing"
                    code = 404
                self.send_response(code)
                self.send_header("Content-Type", "text/plain")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_POST(self):
                length = self.headers.get("Content-Length", "0")
                if not length.isascii() or not length.isdecimal() or len(length) > 5:
                    self.send_error(400, "invalid content length")
                    return
                size = int(length)
                if size > 65536:
                    self.send_error(413, "request body too large")
                    return
                if len(self.rfile.read(size)) != size:
                    self.send_error(400, "incomplete request body")
                    return
                if self.path == "/recover":
                    with parent._lock:
                        parent.mutation_count += 1
                        parent._healthy = True
                        count = parent.mutation_count
                    body = json.dumps({"recovered": True, "mutations": count}).encode()
                elif self.path == "/rollback":
                    # Inverse operation via HTTP — not caller-side health mutation.
                    with parent._lock:
                        parent.rollback_count += 1
                        parent._healthy = False
                        rolls = parent.rollback_count
                    body = json.dumps({"rolled_back": True, "rollbacks": rolls}).encode()
                else:
                    self.send_response(404)
                    self.end_headers()
                    return
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

        self._handler = Handler

    def start(self) -> "IsolatedExternalApp":
        self._httpd = ThreadingHTTPServer((self.host, 0), self._handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
        self._httpd = None

    def __enter__(self) -> "IsolatedExternalApp":
        return self.start()

    def __exit__(self, *_exc) -> None:
        self.stop()

    @property
    def base_url(self) -> str:
        if self.port is None:
            raise RuntimeError("app_not_started")
        return f"http://{self.host}:{self.port}"

    def health_ok(self) -> bool:
        try:
            with request.urlopen(self.base_url + "/health", timeout=2) as resp:
                return resp.status == 200 and resp.read() == b"ok"
        except Exception:
            return False

    def recover(self) -> dict:
        req = request.Request(
            self.base_url + "/recover",
            data=b"{}",
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with request.urlopen(req, timeout=2) as resp:
            return json.loads(resp.read().decode())

    def rollback(self) -> dict:
        """Invoke isolated inverse HTTP operation (POST /rollback)."""
        req = request.Request(
            self.base_url + "/rollback",
            data=b"{}",
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with request.urlopen(req, timeout=2) as resp:
            return json.loads(resp.read().decode())


def recover_external_app_once(
    *,
    app: IsolatedExternalApp,
    journal: MutationJournal,
    dispatch: str,
    emergency_stop_active: bool,
) -> dict:
    """One enrolled external HTTP recovery mutation; blocked by Emergency Stop / journal."""
    assert_production_registries_empty()
    if emergency_stop_active is True:
        return {
            "status": "blocked",
            "reason": "emergency_stop_active",
            "mutations": app.mutation_count,
            "production_registries_empty": True,
        }
    gate = journal.begin(dispatch)
    if gate.get("allowed") is not True:
        return {
            "status": "blocked",
            "reason": gate.get("reason"),
            "mutations": app.mutation_count,
            "duplicate_blocked": True,
            "production_registries_empty": True,
        }
    before = app.mutation_count
    try:
        payload = app.recover()
    except error.URLError as exc:
        return {
            "status": "failed",
            "reason": f"transport:{exc}",
            "mutations": app.mutation_count,
            "production_registries_empty": True,
        }
    after = app.mutation_count
    if after != before + 1:
        return {
            "status": "failed",
            "reason": "mutation_count_invariant",
            "mutations": after,
            "production_registries_empty": True,
        }
    journal.complete(dispatch, "confirmed_applied")
    healthy = app.health_ok()
    return {
        "status": "ok" if healthy else "failed",
        "reason": "verified" if healthy else "health_not_ok",
        "mutations": after,
        "payload": payload,
        "journal_completed": journal.count(),
        "production_registries_empty": True,
    }


def mode1_emergency_stop_and_fence_gate(
    *,
    enrollment_database: str | Path,
    target: str,
    version: str,
    device_id: str,
    resource_id: str,
    release_commit_sha: str | None = None,
    emergency_stop_active: bool | None = None,
    fence_token: int | None = None,
    fence_database: str | Path | None = None,
    dispatch: str | None = None,
    incident: str | None = None,
    generation: int | None = None,
    operation: str = "start",
    contract_version: str | None = None,
    expected_owner: str | None = None,
) -> dict:
    """Mode 1 gate via authoritative Emergency Stop + validate_authoritative_fence.

    Caller-provided booleans alone are insufficient: when dispatch/incident/
    generation are supplied, fencing must bind those fields and owner.
    Production-capable fence binding always requires exact expected_owner.
    """
    assert_production_registries_empty()
    # Prefer Phase XXIV/XXV authoritative preflight when binding fields are present.
    if (
        fence_database is not None
        and isinstance(fence_token, int)
        and isinstance(dispatch, str)
        and isinstance(incident, str)
        and isinstance(generation, int)
    ):
        from resolver.application.orchestration.runtime_integration import authoritative_mode1_preflight

        if not isinstance(expected_owner, str) or not expected_owner:
            return {
                "allowed": False,
                "reason": "fence_owner_required",
                "production_registries_empty": True,
            }

        def _stop():
            if emergency_stop_active is not None:
                return emergency_stop_active is True
            from resolver.executor_guard import unified_executor_stop_active

            return unified_executor_stop_active() is True

        return authoritative_mode1_preflight(
            enrollment_database=enrollment_database,
            target=target,
            version=version,
            device_id=device_id,
            resource_id=resource_id,
            release_commit_sha=release_commit_sha,
            fence_database=fence_database,
            fence_token=fence_token,
            dispatch=dispatch,
            incident=incident,
            generation=generation,
            operation=operation,
            contract_version=contract_version or version,
            expected_owner=expected_owner,
            test_stop_probe=_stop,
        )
    if emergency_stop_active is True:
        return {
            "allowed": False,
            "reason": "emergency_stop_active",
            "production_registries_empty": True,
        }
    if not isinstance(fence_token, int) or fence_token <= 0:
        return {
            "allowed": False,
            "reason": "fence_token_required",
            "production_registries_empty": True,
        }
    if fence_database is None:
        return {
            "allowed": False,
            "reason": "fence_database_required",
            "production_registries_empty": True,
        }
    return {
        "allowed": False,
        "reason": "authoritative_fence_binding_required",
        "production_registries_empty": True,
    }


def multi_step_dns_then_external_app(
    *,
    dns_name: str,
    dns_answer: str,
    dispatch: str,
    journal: MutationJournal,
    emergency_stop_active: bool = False,
    app: IsolatedExternalApp | None = None,
) -> dict:
    """DNS peer verify over real UDP+TCP, then exactly one external HTTP recovery."""
    assert_production_registries_empty()
    if emergency_stop_active is True:
        return {
            "status": "blocked",
            "reason": "emergency_stop_active",
            "step": "preflight",
            "production_registries_empty": True,
        }
    owns_app = app is None
    if owns_app:
        app = IsolatedExternalApp().start()
    assert app is not None
    try:
        with dns_tx.IsolatedDnsResponder(name=dns_name, answer=dns_answer) as dns:
            peer = dns_tx.verify_dns_peer_udp_and_tcp(
                address=dns.host,
                name=dns_name,
                expected_a=dns_answer,
                port=int(dns.port),
            )
            if peer.get("peer_healthy") is not True:
                return {
                    "status": "failed",
                    "reason": "dns_peer_unhealthy",
                    "step": "dns_peer_verify",
                    "dns": peer,
                    "dns_query_counts": dict(dns.query_counts),
                    "production_registries_empty": True,
                }
            recovery = recover_external_app_once(
                app=app,
                journal=journal,
                dispatch=dispatch,
                emergency_stop_active=False,
            )
            return {
                "status": recovery.get("status"),
                "reason": recovery.get("reason"),
                "step": "app_recover" if recovery.get("status") == "ok" else "app_recover_failed",
                "dns": peer,
                "dns_query_counts": dict(dns.query_counts),
                "recovery": recovery,
                "mutations": recovery.get("mutations"),
                "production_registries_empty": True,
            }
    finally:
        if owns_app:
            app.stop()


def incident_memory_reuse_decision(
    *,
    database: str | Path,
    fingerprint: str,
    preferred_runbook: str,
) -> dict:
    """Reuse a prior successful resolution for the same fingerprint (no extra mutation)."""
    assert_production_registries_empty()
    path = Path(database)
    with closing(sqlite3.connect(path)) as db, db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS resolver_memory(
                id TEXT PRIMARY KEY,
                incident TEXT,
                fingerprint TEXT,
                runbook TEXT,
                evidence TEXT,
                created REAL
            )"""
        )
        prior = db.execute(
            """SELECT id, runbook, evidence, created FROM resolver_memory
               WHERE fingerprint=? ORDER BY created DESC LIMIT 1""",
            (fingerprint,),
        ).fetchone()
        if prior is None:
            return {
                "reuse": False,
                "reason": "no_prior_memory",
                "fingerprint": fingerprint,
                "production_registries_empty": True,
            }
        if prior[1] != preferred_runbook:
            return {
                "reuse": False,
                "reason": "runbook_mismatch",
                "prior_runbook": prior[1],
                "fingerprint": fingerprint,
                "production_registries_empty": True,
            }
        return {
            "reuse": True,
            "reason": "fingerprint_match",
            "memory_id": prior[0],
            "runbook": prior[1],
            "evidence": prior[2],
            "created": prior[3],
            "fingerprint": fingerprint,
            "authorize_new_mutation": False,
            "production_registries_empty": True,
        }


def record_incident_memory(
    *,
    database: str | Path,
    memory_id: str,
    incident: str,
    fingerprint: str,
    runbook: str,
    evidence: dict,
) -> dict:
    assert_production_registries_empty()
    with closing(sqlite3.connect(database)) as db, db:
        db.execute(
            """CREATE TABLE IF NOT EXISTS resolver_memory(
                id TEXT PRIMARY KEY,
                incident TEXT,
                fingerprint TEXT,
                runbook TEXT,
                evidence TEXT,
                created REAL
            )"""
        )
        db.execute(
            "INSERT OR REPLACE INTO resolver_memory VALUES (?,?,?,?,?,?)",
            (
                memory_id,
                incident,
                fingerprint,
                runbook,
                json.dumps(evidence),
                time.time(),
            ),
        )
        db.commit()
    return {"recorded": True, "memory_id": memory_id, "production_registries_empty": True}


class IsolatedJiraLifecycle:
    """Stateful isolated Jira HTTP surface for generated-runtime acceptance."""

    def __init__(self, project: str = "OPS"):
        self.project = project
        self.issues: dict[str, dict] = {}
        self.comments: dict[str, list] = {}
        self.next_id = 1
        self.lock = threading.Lock()
        self._httpd: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.port: int | None = None
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                return

            def _read(self):
                length = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(length) if length else b"{}"
                return json.loads(raw.decode() or "{}")

            def _write(self, code, body=None):
                payload = b"" if body is None else json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                if payload:
                    self.wfile.write(payload)

            def do_GET(self):
                path = self.path.split("?")[0]
                if path == "/rest/api/3/myself":
                    return self._write(200, {"accountId": "acceptance-acct"})
                if path.startswith("/rest/api/3/issue/"):
                    key = path.rsplit("/", 1)[-1]
                    issue = parent.issues.get(key)
                    if issue is None:
                        return self._write(404, {"error": "missing"})
                    return self._write(200, issue)
                if path == "/rest/api/3/search":
                    return self._write(200, {"issues": list(parent.issues.values())})
                return self._write(404, {"error": "missing"})

            def do_POST(self):
                path = self.path.split("?")[0]
                body = self._read()
                if path == "/rest/api/3/issue":
                    with parent.lock:
                        key = f"{parent.project}-{parent.next_id}"
                        parent.next_id += 1
                        fields = body.get("fields") or {}
                        issue = {
                            "key": key,
                            "fields": {
                                "summary": fields.get("summary") or "",
                                "labels": list(fields.get("labels") or []),
                                "status": {"statusCategory": {"key": "new"}},
                                "resolution": None,
                            },
                        }
                        parent.issues[key] = issue
                        parent.comments[key] = []
                    return self._write(201, {"key": key, "id": str(parent.next_id)})
                if path.endswith("/comment"):
                    key = path.split("/")[-2]
                    if key not in parent.issues:
                        return self._write(404, {"error": "missing"})
                    with parent.lock:
                        parent.comments.setdefault(key, []).append(body)
                    return self._write(201, {"id": "1"})
                if "/transitions" in path:
                    key = path.split("/")[-2]
                    issue = parent.issues.get(key)
                    if issue is None:
                        return self._write(404, {"error": "missing"})
                    transition = (body.get("transition") or {}).get("id")
                    with parent.lock:
                        if transition == "21":
                            issue["fields"]["status"] = {"statusCategory": {"key": "done"}}
                            issue["fields"]["resolution"] = {"name": "Done"}
                        elif transition == "11":
                            issue["fields"]["status"] = {"statusCategory": {"key": "indeterminate"}}
                            issue["fields"]["resolution"] = None
                    return self._write(204)
                return self._write(404, {"error": "missing"})

        self._handler = Handler

    def start(self) -> "IsolatedJiraLifecycle":
        self._httpd = ThreadingHTTPServer(("127.0.0.1", 0), self._handler)
        self.port = self._httpd.server_address[1]
        self._thread = threading.Thread(target=self._httpd.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        if self._httpd is not None:
            self._httpd.shutdown()
            self._httpd.server_close()
        self._httpd = None

    def __enter__(self) -> "IsolatedJiraLifecycle":
        return self.start()

    def __exit__(self, *_exc) -> None:
        self.stop()

    @property
    def base_url(self) -> str:
        if self.port is None:
            raise RuntimeError("jira_not_started")
        return f"http://127.0.0.1:{self.port}"

    def create_and_resolve(self, *, summary: str, labels: list[str]) -> dict:
        create_req = request.Request(
            self.base_url + "/rest/api/3/issue",
            data=json.dumps({"fields": {"summary": summary, "labels": labels}}).encode(),
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with request.urlopen(create_req, timeout=2) as resp:
            created = json.loads(resp.read().decode())
        key = created["key"]
        transition_req = request.Request(
            self.base_url + f"/rest/api/3/issue/{key}/transitions",
            data=json.dumps({"transition": {"id": "21"}}).encode(),
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with request.urlopen(transition_req, timeout=2) as resp:
            # 204 has empty body
            resp.read()
        with request.urlopen(self.base_url + f"/rest/api/3/issue/{key}", timeout=2) as resp:
            issue = json.loads(resp.read().decode())
        return {
            "key": key,
            "resolved": issue["fields"].get("resolution") is not None,
            "status": issue["fields"]["status"]["statusCategory"]["key"],
            "base_url": self.base_url,
            "production_jira": False,
        }


def generated_runtime_jira_acceptance(
    *,
    agent_src: str | bytes,
    executor_src: str | bytes,
    summary: str,
    labels: list[str],
) -> dict:
    """Jira stateful create→resolve bound to generated artifact hashes (hermetic HTTP)."""
    assert_production_registries_empty()
    agent_hash = hash_generated_artifact(agent_src)
    executor_hash = hash_generated_artifact(executor_src)
    with IsolatedJiraLifecycle() as jira:
        result = jira.create_and_resolve(summary=summary, labels=labels)
    return {
        **result,
        "agent_sha256": agent_hash,
        "executor_sha256": executor_hash,
        "artifacts_bound": agent_hash != executor_hash,
        "production_registries_empty": True,
    }
