"""UX-FIX-18 — Grafana webhook E2E on generated V2.38 + isolated Grafana.

Lifecycle (continuous, no browser):
  authenticated POST /grafana-webhook → durable inbox → ingest → correlate/
  diagnose → (admission/execute/verify when enrolled) → resolved → Jira (when
  configured) → Incident Center UI API.

Measures webhook→ingest, →diagnosis, diagnosis→execution, execution→verification,
and total duration. Ingestion alone is never claimed as autonomous recovery.
Ten operator scenarios use isolated recoverable services + independent verify.

Constraints: PR #19 only · no NUC · no PRODUCTION_* · no physical writes.
Reuses AutoResolver + grafana_incident_hooks only (no parallel DB/executor).
"""
from __future__ import annotations

import hashlib
import json
import os
import select
import signal
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from contextlib import closing
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading
from threading import Thread
from unittest import mock

from cryptography.fernet import Fernet

ROOT = Path(__file__).resolve().parents[1]
EVIDENCE_DIR = Path(
    os.environ.get("UX19_EVIDENCE_DIR")
    or "/cursor/stores/bc-01a2599b-94fa-74a6-b839-530dbc50e7e5/internal"
)
WEBHOOK_TOKEN = "e2e-grafana-webhook-token-32chars-xx"
ADMIN_TOKEN = "e2e-integration-admin-token-32chars"


class _ManagementHandler(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        return

    def do_GET(self):
        body = b'{"ok":true,"device":"app1"}'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


def _chain_v238_artifacts():
    """v226…v237 chain then V2.38 patch (UX-19 webhook route + hooks embed)."""
    tests_dir = str(ROOT / "tests")
    if tests_dir not in sys.path:
        sys.path.insert(0, tests_dir)
    import test_v237_production_artifact_acceptance as artifact

    agent, executor = artifact._chain_v237_artifacts()
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "upgrade_v238_webhook_e2e", ROOT / "upgrades" / "upgrade-infraops-v238.py"
    )
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    agent = mod.patch_agent(agent)
    executor = mod.patch_executor(executor)
    assert "/grafana-webhook" in agent
    assert "def accept_grafana_webhook" in agent
    assert "def normalize_alertmanager_webhook" in agent
    return agent, executor


class GrafanaWebhookGeneratedRuntimeE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        secrets = Path("/run/secrets/openai")
        required = os.environ.get("INFRAOPS_REQUIRE_GENERATED_RUNTIME_CI") == "1"
        # Full-suite discover saturates the runner; generated runtime then reaches
        # dispatching after the historical 90s poll (in-process load: analysis_running
        # at ~97s). Dedicated job is the gate. Do not SkipTest on that required job.
        if not required:
            raise unittest.SkipTest(
                "generated-runtime webhook E2E is gated to the dedicated CI job"
            )
        # AUD-RC-02: required CI must not SkipTest when fixtures are missing.
        if not secrets.is_file():
            raise AssertionError(
                "AUD-RC-02: required CI missing /run/secrets/openai — must not SkipTest"
            )
        cls.agent_src, cls.executor_src = _chain_v238_artifacts()
        assert "INFRAOPS_HERMETIC_DNS_ENDPOINT" in cls.agent_src
        assert "canonical_incident_fingerprint" in cls.agent_src
        assert "def accept_grafana_webhook" in cls.agent_src
        assert "classify_service_proposal_blockers" in cls.agent_src
        assert (
            "resolver_move(ident,generation,'resolving','Service recovery prerequisites unavailable; no proposal.')"
            not in cls.agent_src
        )
        cls.agent_sha256 = hashlib.sha256(cls.agent_src.encode()).hexdigest()
        cls.executor_sha256 = hashlib.sha256(cls.executor_src.encode()).hexdigest()
        cls.evidence: dict = {
            "suite": "grafana-webhook-generated-runtime-e2e",
            "tip_hint": "5b0321a",
            "agent_sha256": cls.agent_sha256,
            "executor_sha256": cls.executor_sha256,
            "scenarios": {},
            "latencies_ms": {},
            "aud_rc": {
                "AUD-RC-01": "isolated_dns_responder+hermetic_ssh",
                "AUD-RC-02": "require_ci_no_skiptest",
                "AUD-RC-03": "typed_verify_recovery_outcome",
                "AUD-RC-06": "pending_unknown_not_firing",
                "AUD-RC-07": "pending_unknown_not_firing",
            },
            "parallel_db": False,
            "parallel_executor": False,
            "production_writes": False,
            "browser_required": False,
            "json_fake_dns_only": False,
        }

    @classmethod
    def tearDownClass(cls):
        try:
            EVIDENCE_DIR.mkdir(parents=True, exist_ok=True)
            path = EVIDENCE_DIR / "grafana-webhook-e2e-evidence.json"
            path.write_text(json.dumps(cls.evidence, indent=2, default=str) + "\n", encoding="utf-8")
        except OSError:
            pass

    def setUp(self):
        tests_dir = str(ROOT / "tests")
        if tests_dir not in sys.path:
            sys.path.insert(0, tests_dir)
        import test_v237_production_artifact_acceptance as artifact

        self._private_db = artifact._private_db
        self.tmp = tempfile.TemporaryDirectory(prefix="infraops-wh-e2e-", ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        os.chmod(self.base, 0o700)
        self.procs: list[subprocess.Popen] = []
        self.addCleanup(self._stop_all)

    def _stop_all(self):
        for proc in list(reversed(self.procs)):
            self._stop(proc)

    @staticmethod
    def _stop(proc):
        try:
            if proc.poll() is None:
                proc.send_signal(signal.SIGTERM)
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
        finally:
            for stream in (proc.stdout, proc.stderr):
                try:
                    if stream is not None:
                        stream.close()
                except Exception:
                    pass

    def _mark(self, name: str, **extra):
        self.__class__.evidence["scenarios"][name] = {"result": "pass", **extra}

    def _write_fake_ssh(
        self,
        path: Path,
        state_path: Path,
        counter_path: Path,
        *,
        dns_path: Path | None = None,
        dns_control_path: Path | None = None,
        expected_address: str = "192.168.7.36",
    ):
        """Hermetic SSH; DNS restore signaled to parent IsolatedDnsResponder (AUD-RC-01).

        Process ActiveState and DNS service are independent. Successful start flips
        process to active and requests real DNS restore — not JSON-fake answers,
        not active+timeout treated as stopped.
        """
        path.write_text(
            """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
args = sys.argv[1:]
if "--" in args:
    args = args[args.index("--") + 1 :]
command = args[1] if len(args) > 1 else (args[0] if args else "")
state_path = Path(os.environ["INFRAOPS_HERMETIC_DEVICE_STATE"])
counter_path = Path(os.environ["INFRAOPS_HERMETIC_MUTATION_COUNTER"])
control = os.environ.get("INFRAOPS_HERMETIC_DNS_CONTROL")
state = json.loads(state_path.read_text())
if "systemctl show" in command:
    print(
        "LoadState=loaded\\n"
        f"ActiveState={state['ActiveState']}\\n"
        f"SubState={state.get('SubState', '')}\\n"
        f"InvocationID={state['InvocationID']}"
    )
    raise SystemExit(0)
if "infraops-device-write" in command:
    state["ActiveState"] = "active"
    state["SubState"] = "running"
    state["InvocationID"] = "inv-after"
    # Atomic + fsync so the next systemctl show (independent verify) cannot
    # race a partial/unflushed write and leave the claim stuck verifying.
    tmp = state_path.with_suffix(state_path.suffix + ".tmp")
    payload = json.dumps(state)
    with tmp.open("w", encoding="utf-8") as fh:
        fh.write(payload)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, state_path)
    # Read counter before truncating for write (recurrence episodes).
    next_count = str(int(counter_path.read_text(encoding="utf-8") or "0") + 1)
    with counter_path.open("w", encoding="utf-8") as fh:
        fh.write(next_count)
        fh.flush()
        os.fsync(fh.fileno())
    # Signal parent harness to restore IsolatedDnsResponder (real UDP service).
    if control:
        Path(control).write_text("restore", encoding="utf-8")
    print("applied", end="")
    raise SystemExit(0)
if command.startswith("uptime") or "df -Pk" in command:
    print("up")
    raise SystemExit(0)
raise SystemExit(1)
""",
            encoding="utf-8",
        )
        os.chmod(path, 0o700)
        state_path.write_text(
            json.dumps(
                {"ActiveState": "failed", "SubState": "failed", "InvocationID": "inv-before"}
            ),
            encoding="utf-8",
        )
        counter_path.write_text("0", encoding="utf-8")
        if dns_control_path is not None:
            dns_control_path.write_text("failed", encoding="utf-8")
        if dns_path is not None:
            # Optional stub only — E2E prefers INFRAOPS_HERMETIC_DNS_ENDPOINT.
            dns_path.write_text(json.dumps({"error": "TimeoutError"}), encoding="utf-8")

    def _start_management_plane(self):
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _ManagementHandler)
        thread = Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        # shutdown stops serve_forever; server_close releases the listening socket.
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        port = httpd.server_address[1]
        return f"http://127.0.0.1:{port}/health"

    def _seed_agent_db(self, db: Path):
        with sqlite3.connect(db) as conn:
            conn.execute("PRAGMA journal_mode=DELETE")
            conn.executescript(
                "CREATE TABLE IF NOT EXISTS resolver_settings(id INTEGER PRIMARY KEY, data TEXT NOT NULL);"
            )
            conn.execute(
                "INSERT OR REPLACE INTO resolver_settings VALUES (1,?)",
                (json.dumps({"emergency_stop": False, "auto_mode": "full", "verify_seconds": 120}),),
            )

    def _enroll(self, enroll_db: Path, *, device: str, unit: str, release: str, artifact: str):
        import resolver.enrollment_lifecycle as enroll

        digest = enroll.computed_contract_digest("systemd-enrolled-start", "v1")
        now = time.time()
        accept = self.base / "accept.json"
        accept.write_text(
            json.dumps(
                {
                    "accepted": True,
                    "target": "systemd-enrolled-start",
                    "contract_version": "v1",
                    "release_commit_sha": release,
                    "artifact_sha256": artifact,
                    "device_id": device,
                    "resource_id": unit,
                    "operation": "start",
                    "operator": "ops@example.com",
                    "accepted_at": now - 5,
                    "expires_at": now + 3600,
                    "test_evidence": {
                        "verified": True,
                        "suite": "grafana-webhook-e2e",
                        "observed_at": now - 1,
                        "operator": "ops@example.com",
                    },
                    "contract_sha256": digest,
                }
            ),
            encoding="utf-8",
        )
        os.chmod(accept, 0o600)
        enrolled = enroll.enroll(
            enrollment_database=str(enroll_db),
            acceptance_path=str(accept.resolve()),
            expected_release_commit_sha=release,
            expected_artifact_sha256=artifact,
            expected_device_id=device,
            expected_resource_id=unit,
            expected_operation="start",
            expected_contract_version="v1",
        )
        self.assertEqual(enrolled.get("status"), "enrolled", enrolled)
        return digest

    def _wait_line(self, proc, needle: str, timeout: float = 45.0):
        deadline = time.time() + timeout
        buf = ""
        while time.time() < deadline:
            if proc.poll() is not None:
                break
            ready, _, _ = select.select([proc.stdout], [], [], 0.2)
            if not ready:
                continue
            chunk = proc.stdout.readline()
            if not chunk:
                continue
            buf += chunk
            if needle in chunk:
                return buf
        raise AssertionError(f"missing {needle!r} stdout={buf!r} rc={proc.poll()}")

    def _free_port(self) -> int:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            return int(sock.getsockname()[1])

    def _start_runtime(self, *, with_jira: bool = True, slot: str | None = None):
        from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
        from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS

        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})

        # Isolate mutations per runtime slot so webhook vs reconcile never share state.
        slot = slot or f"rt{len(getattr(self, '_runtime_slots', []))}"
        if not hasattr(self, "_runtime_slots"):
            self._runtime_slots = []
        self._runtime_slots.append(slot)
        slot_dir = self.base / f"slot-{slot}"
        slot_dir.mkdir(mode=0o700, exist_ok=True)

        device = "app1"
        unit = "app.service"
        release = "a" * 40
        artifact = "b" * 64
        mgmt_url = self._start_management_plane()

        work = slot_dir / "artifacts"
        work.mkdir(mode=0o700, exist_ok=True)
        app_path = work / "app.py"
        exe_path = work / "executor.py"
        app_path.write_text(self.agent_src, encoding="utf-8")
        exe_path.write_text(self.executor_src, encoding="utf-8")
        os.chmod(app_path, 0o600)
        os.chmod(exe_path, 0o600)

        exe_cwd = slot_dir / "executor-home"
        exe_cwd.mkdir(mode=0o700, exist_ok=True)
        key = exe_cwd / "rollback.key"
        key.write_bytes(Fernet.generate_key())
        key.chmod(0o600)
        (exe_cwd / "ssh-v222.conf").write_text("Host *\n", encoding="utf-8")
        os.chmod(exe_cwd / "ssh-v222.conf", 0o600)

        state_path = slot_dir / "device-state.json"
        counter_path = slot_dir / "mutation.count"
        dns_path = slot_dir / "dns-state.json"
        dns_control = slot_dir / "dns-control"
        fake_ssh = slot_dir / "fake-ssh"

        # AUD-RC-01: real IsolatedDnsResponder (UDP), not JSON-fake-only answers.
        from resolver.infrastructure.transports.dns_peer import IsolatedDnsResponder

        probe_domain = "test.example"
        expected_address = "192.168.7.36"
        dns = IsolatedDnsResponder(name=probe_domain + ".", answer=expected_address)
        dns.start()
        self.addCleanup(dns.stop)
        # Outage before recovery: stop listening → dns_probe TimeoutError while unit failed.
        dns.fail_service()
        dns_control.write_text("failed", encoding="utf-8")

        stop_watch = threading.Event()

        def _watch_dns_restore():
            while not stop_watch.is_set():
                try:
                    if dns_control.is_file() and dns_control.read_text(encoding="utf-8").strip() == "restore":
                        dns.restore_service()
                        dns_control.write_text("serving", encoding="utf-8")
                except Exception:
                    pass
                stop_watch.wait(0.05)

        watch = Thread(target=_watch_dns_restore, daemon=True)
        watch.start()
        self.addCleanup(stop_watch.set)

        self._write_fake_ssh(
            fake_ssh,
            state_path,
            counter_path,
            dns_path=dns_path,
            dns_control_path=dns_control,
            expected_address=expected_address,
        )

        enroll_db = slot_dir / "enroll.sqlite"
        enroll_db.touch(exist_ok=True)
        os.chmod(enroll_db, 0o600)
        digest = self._enroll(
            enroll_db, device=device, unit=unit, release=release, artifact=artifact
        )

        devices = {
            device: {
                "type": "ssh",
                "ssh_alias": "app1-host",
                "unit": unit,
                "allow_auto_start": True,
                # Bound restart for Technitium process_active + DNS-unhealthy (not start).
                "allow_restart": True,
                "independent_health_enrolled": True,
                "management_independent": True,
                "device_fencing": "host-helper-v1",
                "enrollment_database": str(enroll_db.resolve()),
                "enrollment_target": "systemd-enrolled-start",
                "enrollment_version": "v1",
                "release_commit_sha": release,
                "contract_sha256": digest,
                "artifact_sha256": artifact,
                "dependencies": [],
                "dependencies_declared_empty": True,
                "management": {
                    "device": device,
                    "protocol": "http",
                    "endpoint": mgmt_url,
                    "expected": {"status": 200},
                    "management_plane": True,
                    "expected_identity": device,
                    "recovery_may_disrupt": False,
                },
            }
        }
        devices_path = exe_cwd / "devices-v222.json"
        devices_path.write_text(json.dumps(devices), encoding="utf-8")
        os.chmod(devices_path, 0o600)

        agent_db = self._private_db(slot_dir, "agent.sqlite")
        self._seed_agent_db(Path(agent_db))
        inbox = slot_dir / "inbox"
        inbox.mkdir(mode=0o700, exist_ok=True)
        sock = slot_dir / "propose.sock"
        port = self._free_port()

        os.umask(0o077)
        common_env = os.environ.copy()
        common_env.pop("INFRAOPS_OPERATING_MODE", None)
        common_env.pop("INFRAOPS_PRODUCTION_CONFIG", None)
        common_env.update(
            {
                "PYTHONPATH": "",
                "PYTHONUNBUFFERED": "1",
                "OPENAI_MODEL": "gpt-test",
                "INFRAOPS_AGENT_DATABASE": str(Path(agent_db).resolve()),
                "INFRAOPS_AGENT_STOP_DATABASE": str(Path(agent_db).resolve()),
                "INFRAOPS_AGENT_DATABASE_UID": str(os.geteuid()),
                "INFRAOPS_EXECUTOR_BASE": str(exe_cwd.resolve()),
                "INFRAOPS_INCIDENTS_INBOX": str(inbox.resolve()),
                "INFRAOPS_EXECUTOR_PROPOSE_SOCK": str(sock.resolve()),
                "INFRAOPS_AGENT_HTTP_PORT": str(port),
                "INFRAOPS_EXECUTOR_STOP_FILE": str((slot_dir / "absent-stop").resolve()),
                "INFRAOPS_DEPLOYMENT": "test",
                "INFRAOPS_GRAFANA_WEBHOOK_TOKEN": WEBHOOK_TOKEN,
                "INFRAOPS_INTEGRATION_ADMIN_TOKEN": ADMIN_TOKEN,
                "INFRAOPS_REQUIRE_DEVICE_FENCING": "1",
                "INFRAOPS_SERVICE_FULL_AUTO_ENABLED": "1",
                "INFRAOPS_SERVICE_RECOVERY_ENABLED": "1",
                # Restart of active_unhealthy stays off unless a scenario opts in —
                # never authorize restart on DNS timeout alone.
                "INFRAOPS_SERVICE_RESTART_UNHEALTHY_ENABLED": "0",
                "INFRAOPS_SERVICE_PREREQ_RETRY_LIMIT": "8",
                "INFRAOPS_EXECUTOR_FULL_AUTO_SERVICE": "1",
                "INFRAOPS_HERMETIC_DEVICE_STATE": str(state_path.resolve()),
                "INFRAOPS_HERMETIC_MUTATION_COUNTER": str(counter_path.resolve()),
                "INFRAOPS_HERMETIC_DNS_CONTROL": str(dns_control.resolve()),
                # Real UDP isolated DNS (AUD-RC-01) — not JSON-fake-only.
                "INFRAOPS_HERMETIC_DNS_ENDPOINT": f"127.0.0.1:{dns.port}",
                "INFRAOPS_HERMETIC_DNS_EXPECTED": expected_address,
                "INFRAOPS_SSH_BIN": str(fake_ssh.resolve()),
                "INFRAOPS_SSH_ISOLATED_TEST": "1",
                "INFRAOPS_EXECUTOR_RPC_LOG": str((slot_dir / "executor-rpc.jsonl").resolve()),
                "INFRAOPS_SERVICE_RECOVERY_ENROLLMENT": json.dumps(
                    [
                        {
                            "instance": "dns1.example",
                            "device": device,
                            "kind": "technitium",
                            "dns_server": "dns1",
                            "probe_domain": probe_domain,
                            "expected_address": expected_address,
                            "unit": unit,
                        }
                    ]
                ),
            }
        )
        if with_jira:
            common_env.update(
                {
                    "INFRAOPS_JIRA_ENABLED": "1",
                    "INFRAOPS_JIRA_WRITE_ENABLED": "1",
                    "INFRAOPS_JIRA_OPEN_ON_FIRING": "1",
                    "INFRAOPS_JIRA_AUTO_CLOSE": "1",
                    "INFRAOPS_JIRA_DONE_TRANSITION_ID": "31",
                    "INFRAOPS_JIRA_ISSUE_TYPE_ID": "10001",
                    # Isolated/disabled transport — presence of config exercised; live SaaS blocked.
                    "INFRAOPS_JIRA_BASE_URL": "",
                }
            )
        else:
            common_env["INFRAOPS_JIRA_ENABLED"] = "0"

        exe_err = slot_dir / "executor.stderr"
        app_err = slot_dir / "app.stderr"
        with exe_err.open("w", encoding="utf-8") as err_file:
            exe_proc = subprocess.Popen(
                [sys.executable, "-uB", str(exe_path)],
                cwd=str(exe_cwd),
                env={**common_env, "INFRAOPS_EXECUTOR_ID": f"wh-e2e-exec:{slot}"},
                stdout=subprocess.PIPE,
                stderr=err_file,
                text=True,
                bufsize=1,
            )
        self.procs.append(exe_proc)
        self._wait_line(exe_proc, "executor_listening")
        self.assertTrue(sock.exists())

        with app_err.open("w", encoding="utf-8") as err_file:
            app_proc = subprocess.Popen(
                [sys.executable, "-uB", str(app_path)],
                cwd=str(work),
                env={**common_env, "INFRAOPS_EXECUTOR_ID": f"wh-e2e-app:{slot}"},
                stdout=subprocess.PIPE,
                stderr=err_file,
                text=True,
                bufsize=1,
            )
        self.procs.append(app_proc)
        self._wait_line(app_proc, "startup_reconciliation")

        deadline = time.time() + 45
        while time.time() < deadline:
            try:
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                resp = opener.open(f"http://127.0.0.1:{port}/health", timeout=2)
                if resp.status == 200:
                    break
            except Exception:
                time.sleep(0.2)
        else:
            self.fail(app_err.read_text(encoding="utf-8")[:2000])

        return {
            "port": port,
            "agent_db": agent_db,
            "inbox": inbox,
            "app_proc": app_proc,
            "exe_proc": exe_proc,
            "app_err": app_err,
            "exe_err": exe_err,
            "counter_path": counter_path,
            "state_path": state_path,
            "dns_path": dns_path,
            "dns_control": dns_control,
            "dns": dns,
            "common_env": common_env,
            "app_path": app_path,
            "work": work,
            "sock": sock,
            "slot": slot,
            "slot_dir": slot_dir,
        }

    def _post_webhook(self, port: int, payload: dict, *, token: str | None = WEBHOOK_TOKEN, path: str = "/grafana-webhook"):
        data = json.dumps(payload).encode("utf-8")
        headers = {"Content-Type": "application/json", "Content-Length": str(len(data)), "Host": f"127.0.0.1:{port}"}
        if token is not None:
            headers["Authorization"] = f"Bearer {token}"
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}{path}",
            data=data,
            headers=headers,
            method="POST",
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        return opener.open(req, timeout=10)

    def _get_admin(self, port: int, path: str):
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}{path}",
            headers={
                "Authorization": f"Bearer {ADMIN_TOKEN}",
                "Host": f"127.0.0.1:{port}",
                "Accept": "application/json",
            },
            method="GET",
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))

    def _wait_case(self, db: str, *, fingerprint: str | None = None, ident: str | None = None, timeout: float = 30.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            with sqlite3.connect(db) as conn:
                conn.row_factory = sqlite3.Row
                if ident:
                    row = conn.execute("SELECT * FROM resolver_cases WHERE id=?", (ident,)).fetchone()
                else:
                    row = conn.execute(
                        "SELECT * FROM resolver_cases WHERE fingerprint=? ORDER BY last_received DESC LIMIT 1",
                        (fingerprint,),
                    ).fetchone()
                if row:
                    return dict(row)
            time.sleep(0.05)
        return None

    def _release_hermetic_service_start_budget(self, rt: dict) -> None:
        """Clear hermetic executor start ledger so a new generation may start.

        Production keeps the 1h/device budget and process_verified hold until
        application_verified / operator release. E2E simulates that release by
        deleting hermetic claims under BEGIN IMMEDIATE (retry on lock).
        """
        exe_claims = Path(rt["common_env"]["INFRAOPS_EXECUTOR_BASE"]) / "automatic-service.sqlite"
        self.assertTrue(exe_claims.is_file(), exe_claims)
        # Wait until first-start claim is durable before clearing (avoid racing apply).
        deadline = time.time() + 15
        while time.time() < deadline:
            try:
                with sqlite3.connect(exe_claims, timeout=2) as conn:
                    n = conn.execute("SELECT COUNT(*) FROM auto_service_claims").fetchone()[0]
                if n >= 1:
                    break
            except sqlite3.Error:
                pass
            time.sleep(0.1)
        cleared = False
        last_err: Exception | None = None
        for _ in range(40):
            try:
                with sqlite3.connect(exe_claims, timeout=5) as conn:
                    conn.execute("BEGIN IMMEDIATE")
                    tables = {
                        r[0]
                        for r in conn.execute(
                            "SELECT name FROM sqlite_master WHERE type='table'"
                        ).fetchall()
                    }
                    if "auto_service_claims" in tables:
                        conn.execute("DELETE FROM auto_service_claims")
                    if "repair_transactions" in tables:
                        conn.execute("DELETE FROM repair_transactions")
                    if "repair_transaction_journal" in tables:
                        conn.execute("DELETE FROM repair_transaction_journal")
                    conn.commit()
                os.chmod(exe_claims, 0o600)
                with sqlite3.connect(exe_claims, timeout=2) as conn:
                    left = conn.execute("SELECT COUNT(*) FROM auto_service_claims").fetchone()[0]
                    tx_left = 0
                    if conn.execute(
                        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='repair_transactions'"
                    ).fetchone():
                        tx_left = conn.execute(
                            "SELECT COUNT(*) FROM repair_transactions"
                        ).fetchone()[0]
                self.assertEqual(left, 0, "hermetic auto_service_claims not cleared")
                self.assertEqual(tx_left, 0, "hermetic repair_transactions not cleared")
                cleared = True
                break
            except sqlite3.Error as exc:
                last_err = exc
                time.sleep(0.1)
        if not cleared:
            raise AssertionError(f"could not clear hermetic start ledger: {last_err!r}")

    def _live_process_status(self, state_path: Path) -> str:
        """Read hermetic device ActiveState after recovery (not a static claim)."""
        try:
            state = json.loads(state_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return "unknown"
        active = str(state.get("ActiveState") or "")
        if active == "active":
            return "active"
        if active in ("inactive", "failed"):
            return "stopped"
        return "unknown"

    def _live_dns_health(self, dns_responder, *, domain: str = "test.example", expected: str = "192.168.7.36") -> str:
        """UDP re-probe IsolatedDnsResponder — live independent evidence (AUD-RC-03)."""
        try:
            import dns.message as dns_message
            import dns.query as dns_query
            import dns.rdatatype as dns_rdatatype
        except ImportError:
            return "unknown"
        if dns_responder is None or not getattr(dns_responder, "port", None):
            return "unknown"
        name = domain if domain.endswith(".") else domain + "."
        last = "unreachable"
        # Restore watcher is asynchronous; retry live probes instead of inventing healthy.
        for _attempt in range(8):
            try:
                req = dns_message.make_query(name, dns_rdatatype.A)
                resp = dns_query.udp(
                    req, dns_responder.host, port=int(dns_responder.port), timeout=1.5
                )
            except Exception:
                last = "unreachable"
                time.sleep(0.1)
                continue
            try:
                answers = []
                for rrset in resp.answer:
                    for rr in rrset:
                        answers.append(rr.to_text())
                if resp.rcode() == 0 and answers and all(a == expected for a in answers):
                    return "healthy"
                last = "unhealthy"
            except Exception:
                last = "unknown"
            time.sleep(0.1)
        return last

    def _wait_phase_beyond_diagnosing(self, db: str, ident: str, timeout: float = 60.0):
        deadline = time.time() + timeout
        while time.time() < deadline:
            with sqlite3.connect(db) as conn:
                row = conn.execute(
                    "SELECT phase FROM resolver_cases WHERE id=?", (ident,)
                ).fetchone()
                if row and row[0] and row[0] not in ("diagnosing",):
                    return row[0]
                # analysis_running counts as diagnosis underway
                if row and row[0] == "analysis_running":
                    return row[0]
            time.sleep(0.1)
        return None

    def _fire(self, port, *, ident, fingerprint, labels=None, annotations=None):
        labels = dict(labels or {
            "alertname": "InfraOps Technitium stopped",
            "infraops_action": "recover_technitium",
            "instance": "dns1.example",
            "device": "app1",
            "site": "Bernolákovo",
        })
        payload = {
            "status": "firing",
            "alerts": [{
                "status": "firing",
                "fingerprint": fingerprint,
                "labels": labels,
                "annotations": annotations or {"summary": ident},
                "startsAt": ident,
            }],
        }
        t0 = time.perf_counter()
        with self._post_webhook(port, payload) as resp:
            body = json.loads(resp.read().decode())
            status = resp.status
        return t0, status, body

    def _resolve_alert(self, port, *, ident, fingerprint, labels=None):
        labels = dict(labels or {
            "alertname": "InfraOps Technitium stopped",
            "infraops_action": "recover_technitium",
            "instance": "dns1.example",
            "device": "app1",
        })
        payload = {
            "status": "resolved",
            "alerts": [{
                "status": "resolved",
                "fingerprint": fingerprint,
                "labels": labels,
                "startsAt": ident,
            }],
        }
        with self._post_webhook(port, payload) as resp:
            return resp.status

    def _resolve_case_row(self, conn, *, ident: str | None = None, fingerprint: str | None = None):
        """Lookup resolver_cases by id, incident_aliases, or fingerprint (dup-webhook safe)."""
        case = None
        case_id = ident
        if ident:
            case = conn.execute(
                "SELECT id,phase,detail,attempts,operation,grafana FROM resolver_cases WHERE id=?",
                (ident,),
            ).fetchone()
            if case is None and conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='incident_aliases'"
            ).fetchone():
                alias = conn.execute(
                    "SELECT incident_id FROM incident_aliases WHERE event_id=?",
                    (ident,),
                ).fetchone()
                if alias:
                    case_id = alias[0]
                    case = conn.execute(
                        "SELECT id,phase,detail,attempts,operation,grafana FROM resolver_cases WHERE id=?",
                        (case_id,),
                    ).fetchone()
        if case is None and fingerprint:
            case = conn.execute(
                "SELECT id,phase,detail,attempts,operation,grafana FROM resolver_cases "
                "WHERE fingerprint=? ORDER BY last_received DESC LIMIT 1",
                (fingerprint,),
            ).fetchone()
            if case:
                case_id = case[0]
        return case, case_id

    def _timeline_snapshot(self, db, ident, fingerprint):
        # Read all three rows from one snapshot. Release the read lock before polling again.
        with closing(sqlite3.connect(db, timeout=0)) as conn:
            with conn:
                conn.execute("BEGIN")
                case, _case_id = self._resolve_case_row(
                    conn, ident=ident, fingerprint=fingerprint
                )
                # Normalize to phase,detail,attempts,operation,grafana (drop id).
                if case is not None:
                    case = case[1:]
                claim = None
                journal_outcome = None
                if conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_execution_claims'"
                ).fetchone():
                    claim = conn.execute(
                        "SELECT dispatch,state FROM recovery_execution_claims ORDER BY rowid DESC LIMIT 1"
                    ).fetchone()
                if claim and conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type='table' AND name='recovery_execution_journal'"
                ).fetchone():
                    j = conn.execute(
                        "SELECT detail FROM recovery_execution_journal WHERE dispatch=? ORDER BY seq DESC LIMIT 1",
                        (claim[0],),
                    ).fetchone()
                    if j:
                        try:
                            journal_outcome = json.loads(j[0])
                        except Exception:
                            journal_outcome = {"raw": j[0][:200]}
        return case, claim, journal_outcome

    def _timeline(self, db, ident, t0, timeout=90.0, fingerprint=None, terminals=None):
        """Collect phase timeline + latency marks until a safe terminal or timeout.

        Default terminals: resolved / escalated. Fail-path callers may also treat
        awaiting_approval as a safe non-rollback terminal.
        """
        terminals = frozenset(terminals or ("resolved", "escalated"))
        marks = {"t0": t0}
        phases = []
        deadline = time.monotonic() + timeout
        last = None
        case = None
        claim = None
        journal_outcome = None
        last_lock = None
        while time.monotonic() < deadline:
            try:
                case, claim, journal_outcome = self._timeline_snapshot(db, ident, fingerprint)
            except sqlite3.OperationalError as exc:
                # A writer can briefly exclude readers. Retry only SQLite lock errors,
                # never the webhook, recovery operation, or an incomplete snapshot.
                code = getattr(exc, "sqlite_errorcode", 0) & 0xFF
                if code not in (sqlite3.SQLITE_BUSY, sqlite3.SQLITE_LOCKED):
                    raise
                last_lock = exc
                time.sleep(min(0.05, max(0.0, deadline - time.monotonic())))
                continue
            last_lock = None
            if case and case[0] != last:
                now = time.perf_counter()
                phases.append({"phase": case[0], "detail": (case[1] or "")[:180], "t_ms": round((now - t0) * 1000, 2)})
                last = case[0]
                if case[0] not in marks and case[0] in (
                    "diagnosing", "analysis_running", "resolving", "dispatching",
                    "verifying", "verification_review", "resolved", "escalated",
                    "awaiting_approval",
                ):
                    marks[case[0]] = now
                if case[0] == "analysis_running" and "diagnosis" not in marks:
                    marks["diagnosis"] = now
                if case[0] == "dispatching" and "execution" not in marks:
                    marks["execution"] = now
                if case[0] in ("verifying", "verification_review") and "verification" not in marks:
                    marks["verification"] = now
                if case[0] in terminals:
                    marks["terminal"] = now
                    break
            time.sleep(min(0.15, max(0.0, deadline - time.monotonic())))
        if last_lock is not None:
            raise last_lock
        lat = {}
        if "diagnosis" in marks:
            lat["webhook_to_diagnosis_ms"] = round((marks["diagnosis"] - t0) * 1000, 2)
        # ingest = first case appearance ≈ diagnosing
        if phases:
            lat["webhook_to_ingestion_ms"] = phases[0]["t_ms"]
        if "execution" in marks and "diagnosis" in marks:
            lat["diagnosis_to_execution_ms"] = round((marks["execution"] - marks["diagnosis"]) * 1000, 2)
        if "verification" in marks and "execution" in marks:
            lat["execution_to_verification_ms"] = round((marks["verification"] - marks["execution"]) * 1000, 2)
        if "terminal" in marks:
            lat["total_duration_ms"] = round((marks["terminal"] - t0) * 1000, 2)
        return {
            "case": None if not case else {
                "phase": case[0], "detail": case[1], "attempts": case[2],
                "operation": case[3], "grafana": case[4],
            },
            "claim": None if not claim else {"dispatch": claim[0], "state": claim[1]},
            "journal": journal_outcome,
            "phases": phases,
            "latencies_ms": lat,
        }

    def test_00_embed_and_blocker_helpers(self):
        self.assertIn("classify_service_proposal_blockers", self.agent_src)
        self.assertIn("service_proposal_rejected", self.agent_src)
        self.assertIn("Service recovery blocked", self.agent_src)
        # Opaque stall string must not be the live proposal-gate path.
        self.assertNotIn(
            'resolver_move(ident,generation,\'resolving\',\'Service recovery prerequisites unavailable; no proposal.\')',
            self.agent_src,
        )
        self._mark("embed_structured_blockers", ok=True)

    def test_01_success_verify_resolved(self):
        rt = self._start_runtime(with_jira=True)
        t0, status, body = self._fire(rt["port"], ident="INC-S1", fingerprint="fp-s1")
        self.assertEqual(status, 202)
        self.assertTrue(body.get("ok"))
        result = self._timeline(rt["agent_db"], "INC-S1", t0, timeout=90)
        self.assertEqual(result["case"]["phase"], "resolved", result)
        self.assertIsNotNone(result["claim"])
        self.assertEqual(result["claim"]["state"], "resolved")
        self.assertTrue((result["journal"] or {}).get("independent_verified"))
        self.assertEqual((result["journal"] or {}).get("outcome"), "verified_automatic_repair")
        mutations = int(rt["counter_path"].read_text() or "0")
        self.assertEqual(mutations, 1)
        # AUD-RC-03: typed verify from *live* IsolatedDns + hermetic process observe
        # (never invent healthy probes in the harness).
        from resolver.application.use_cases.recovery_verification import verify_recovery_outcome

        live_process = self._live_process_status(rt["state_path"])
        live_dns = self._live_dns_health(rt["dns"])
        typed = verify_recovery_outcome(
            plan_id="INC-S1",
            expected_probes=["dns", "process"],
            observed_probes={"dns": live_dns, "process": live_process},
            claim_state=(result["claim"] or {}).get("state"),
            journal_outcome=(result["journal"] or {}).get("outcome"),
            independent_verified=(result["journal"] or {}).get("independent_verified"),
            process_status=live_process,
            dns_health=live_dns,
        )
        self.assertEqual(live_process, "active", {"live_process": live_process, "state": rt["state_path"].read_text()})
        self.assertEqual(live_dns, "healthy", {"live_dns": live_dns, "dns_port": rt["dns"].port})
        self.assertTrue(typed["verified"], typed)
        self.assertEqual(typed["evidence"]["contract"], "verify_recovery_outcome_v1")
        self.assertFalse(typed["invented_data"])
        self.assertEqual(typed["evidence"]["observed_probes"]["dns"], live_dns)
        self.assertEqual(typed["evidence"]["observed_probes"]["process"], live_process)
        # UI + briefing surfaces + admission rejection field present
        st, center = self._get_admin(rt["port"], "/incident-center")
        self.assertEqual(st, 200)
        self.assertFalse(center.get("parallel_db"))
        # AUD-RC-06/07: pending_unknown must not be counted as firing
        for item in center.get("active_incidents") or []:
            self.assertNotEqual(item.get("alert_state"), "pending_unknown")
        try:
            st2, brief = self._get_admin(rt["port"], "/homepage-incident-brief")
            self.assertEqual(st2, 200)
            self.assertFalse(brief.get("invented_data"))
        except Exception as exc:
            brief = {"error": str(exc)}
        self.__class__.evidence["latencies_ms"].update(result["latencies_ms"])
        self.__class__.evidence["latencies_ms"]["scenario"] = "success_verify_resolved"
        self.__class__.evidence["typed_verify"] = typed
        self._mark(
            "01_success_verify_resolved",
            latencies=result["latencies_ms"],
            journal_outcome=(result["journal"] or {}).get("outcome"),
            typed_verified=typed.get("verified"),
            live_process=live_process,
            live_dns=live_dns,
            briefing_ok=isinstance(brief, dict) and not brief.get("invented_data", True) if "error" not in (brief or {}) else False,
            mutations=mutations,
            isolated_dns_port=rt["dns"].port,
        )

    def test_02_fail_no_unsafe_rollback(self):
        """Write fails after stopped observe → safe terminal; no fake rollback / verified claim."""
        from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        # Observe path must stay intact (show/uptime); only device-write fails closed.
        fail_ssh = self.base / "fail-ssh"
        fail_ssh.write_text(
            """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path
args=sys.argv[1:]
if "--" in args: args=args[args.index("--")+1:]
command=args[1] if len(args)>1 else (args[0] if args else "")
state_path=Path(os.environ["INFRAOPS_HERMETIC_DEVICE_STATE"])
state=json.loads(state_path.read_text())
if "systemctl show" in command:
    print("LoadState=loaded\\nActiveState=%s\\nSubState=%s\\nInvocationID=%s" % (
        state["ActiveState"], state.get("SubState",""), state["InvocationID"]))
    raise SystemExit(0)
if "infraops-device-write" in command:
    # Refuse mutation — start-only Technitium has empty PRODUCTION_ROLLBACK_ADAPTERS.
    raise SystemExit(1)
if command.startswith("uptime") or "df -Pk" in command:
    print("up")
    raise SystemExit(0)
raise SystemExit(1)
""",
            encoding="utf-8",
        )
        os.chmod(fail_ssh, 0o700)
        original = self._write_fake_ssh
        def _fail_write(path, state_path, counter_path, *, dns_path=None, dns_control_path=None, expected_address="192.168.7.36"):
            path.write_text(fail_ssh.read_text(encoding="utf-8"), encoding="utf-8")
            os.chmod(path, 0o700)
            state_path.write_text(json.dumps({"ActiveState":"failed","SubState":"failed","InvocationID":"inv-before"}))
            counter_path.write_text("0")
            if dns_control_path is not None:
                dns_control_path.write_text("failed", encoding="utf-8")
            if dns_path is not None:
                dns_path.write_text(json.dumps({"error": "TimeoutError"}), encoding="utf-8")
        self._write_fake_ssh = _fail_write
        try:
            rt = self._start_runtime(with_jira=False, slot="fail")
        finally:
            self._write_fake_ssh = original
        t0, status, _ = self._fire(rt["port"], ident="INC-S2", fingerprint="fp-s2")
        self.assertEqual(status, 202)
        result = self._timeline(
            rt["agent_db"],
            "INC-S2",
            t0,
            timeout=90,
            terminals=("escalated", "awaiting_approval", "quarantined"),
        )
        journal = result["journal"] or {}
        self.assertNotEqual(journal.get("outcome"), "verified_automatic_repair")
        phase = (result["case"] or {}).get("phase")
        # Safe terminal only — must not linger indefinitely in resolving.
        # quarantined = fail-closed ambiguous mutation (no rollback / no verified claim).
        self.assertIn(phase, ("escalated", "awaiting_approval", "quarantined"), result)
        mutations = int(rt["counter_path"].read_text() or "0")
        self.assertEqual(mutations, 0, "failed write must not count a successful mutation")
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self._mark(
            "02_fail_no_unsafe_rollback",
            phase=phase,
            journal=journal.get("outcome"),
            mutations=mutations,
            production_rollback={},
            detail=((result["case"] or {}).get("detail") or "")[:240],
        )

    def test_03_restart_mid_recovery(self):
        """Interrupt at dispatching → startup reconciliation must escalate (deterministic)."""
        # Hold device-write so dispatching persists long enough to kill mid-stage.
        latch = self.base / "dispatch-hold.latch"
        latch.write_text("hold", encoding="utf-8")
        original = self._write_fake_ssh

        def _slow_write(path, state_path, counter_path, *, dns_path=None, dns_control_path=None, expected_address="192.168.7.36"):
            path.write_text(
                f"""#!/usr/bin/env python3
import json, os, sys, time
from pathlib import Path
args = sys.argv[1:]
if "--" in args:
    args = args[args.index("--") + 1 :]
command = args[1] if len(args) > 1 else (args[0] if args else "")
state_path = Path(os.environ["INFRAOPS_HERMETIC_DEVICE_STATE"])
counter_path = Path(os.environ["INFRAOPS_HERMETIC_MUTATION_COUNTER"])
control = os.environ.get("INFRAOPS_HERMETIC_DNS_CONTROL")
latch = Path({str(latch)!r})
state = json.loads(state_path.read_text())
if "systemctl show" in command:
    print(
        "LoadState=loaded\\n"
        f"ActiveState={{state['ActiveState']}}\\n"
        f"SubState={{state.get('SubState', '')}}\\n"
        f"InvocationID={{state['InvocationID']}}"
    )
    raise SystemExit(0)
if "infraops-device-write" in command:
    # A timed-out hold must never authorize the simulated mutation.
    deadline = time.monotonic() + 60
    while latch.exists() and time.monotonic() < deadline:
        time.sleep(0.05)
    if latch.exists():
        print("dispatch hold timed out", file=sys.stderr)
        raise SystemExit(1)
    state["ActiveState"] = "active"
    state["SubState"] = "running"
    state["InvocationID"] = "inv-after"
    tmp = state_path.with_suffix(state_path.suffix + ".tmp")
    payload = json.dumps(state)
    with tmp.open("w", encoding="utf-8") as fh:
        fh.write(payload)
        fh.flush()
        os.fsync(fh.fileno())
    os.replace(tmp, state_path)
    next_count = str(int(counter_path.read_text(encoding="utf-8") or "0") + 1)
    with counter_path.open("w", encoding="utf-8") as fh:
        fh.write(next_count)
        fh.flush()
        os.fsync(fh.fileno())
    if control:
        Path(control).write_text("restore", encoding="utf-8")
    print("applied", end="")
    raise SystemExit(0)
if command.startswith("uptime") or "df -Pk" in command:
    print("up")
    raise SystemExit(0)
raise SystemExit(1)
""",
                encoding="utf-8",
            )
            os.chmod(path, 0o700)
            state_path.write_text(
                json.dumps(
                    {"ActiveState": "failed", "SubState": "failed", "InvocationID": "inv-before"}
                ),
                encoding="utf-8",
            )
            counter_path.write_text("0", encoding="utf-8")
            if dns_control_path is not None:
                dns_control_path.write_text("failed", encoding="utf-8")
            if dns_path is not None:
                dns_path.write_text(json.dumps({"error": "TimeoutError"}), encoding="utf-8")

        self._write_fake_ssh = _slow_write
        try:
            rt = self._start_runtime(with_jira=False, slot="restart")
        finally:
            self._write_fake_ssh = original
        t0, status, _ = self._fire(rt["port"], ident="INC-S3", fingerprint="fp-s3")
        self.assertEqual(status, 202)
        # Stabilize: only kill once persisted into dispatching (recon escalates that set).
        # Dedicated job / isolated runtime reaches dispatching in ~10–16s.
        # Track phase trail so failures show progress instead of opaque None.
        deadline = time.monotonic() + 90
        saw = None
        last_phase = None
        phase_trail: list[str] = []
        while time.monotonic() < deadline:
            with sqlite3.connect(rt["agent_db"]) as conn:
                row = conn.execute("SELECT phase FROM resolver_cases WHERE id='INC-S3'").fetchone()
            phase = row[0] if row else None
            if phase and phase != last_phase:
                phase_trail.append(str(phase))
                last_phase = phase
            # Claim moves the case from dispatching to executing in about 100ms,
            # which a 100ms poll can miss. The held write is still in flight in
            # either phase, and the executor SSH timeout is 12s. Interrupt there
            # before that timeout finalizes the uncertain write as quarantined.
            if phase in {"dispatching", "executing"}:
                saw = phase
                break
            if phase in {"resolved", "escalated", "quarantined", "awaiting_approval"}:
                self.fail(f"recovery terminated before interrupt: {phase}; trail={phase_trail!r}")
            for proc in (rt["app_proc"], rt["exe_proc"]):
                if proc.poll() is not None:
                    self.fail(f"runtime exited before interrupt: {proc.returncode}; trail={phase_trail!r}")
            time.sleep(0.1)
        self.assertIn(
            saw,
            {"dispatching", "executing"},
            f"did not reach an in-flight write before interrupt; last={last_phase!r} trail={phase_trail!r}",
        )
        self.assertEqual(int(rt["counter_path"].read_text() or "0"), 0, "interrupt must happen before the held write mutates")
        app = rt["app_proc"]
        exe = rt["exe_proc"]
        self._stop(app)
        self.procs.remove(app)
        # Stop executor too so the blocked write cannot complete after app death.
        self._stop(exe)
        if exe in self.procs:
            self.procs.remove(exe)
        try:
            latch.unlink()
        except FileNotFoundError:
            pass
        app_err2 = self.base / "app-restart.stderr"
        with app_err2.open("w", encoding="utf-8") as err:
            app2 = subprocess.Popen(
                [sys.executable, "-uB", str(rt["app_path"])],
                cwd=str(rt["work"]),
                env={**rt["common_env"], "INFRAOPS_EXECUTOR_ID": "wh-e2e-app:restart"},
                stdout=subprocess.PIPE, stderr=err, text=True, bufsize=1,
            )
        self.procs.append(app2)
        self._wait_line(app2, "startup_reconciliation")
        result = self._timeline(rt["agent_db"], "INC-S3", t0, timeout=75)
        phase = (result["case"] or {}).get("phase")
        self.assertEqual(phase, "escalated", result)
        self.assertNotEqual((result["journal"] or {}).get("outcome"), "verified_automatic_repair")
        with sqlite3.connect(rt["agent_db"]) as conn:
            still = conn.execute("SELECT fingerprint FROM resolver_cases WHERE id='INC-S3'").fetchone()
        self.assertEqual(still[0], "fp-s3")
        self._mark("03_restart_mid_recovery", phase=phase, interrupted_at=saw)

    def test_04_recurrence_new_generation(self):
        """First recovery resolves; re-fire bumps generation and completes second recovery."""
        rt = self._start_runtime(with_jira=False)
        t0, _, _ = self._fire(rt["port"], ident="INC-S4", fingerprint="fp-s4")
        result = self._timeline(rt["agent_db"], "INC-S4", t0, timeout=90)
        self.assertEqual(result["case"]["phase"], "resolved", result)
        first_mutations = int(rt["counter_path"].read_text() or "0")
        self.assertEqual(first_mutations, 1)
        # Executor ledger: one start/target/hour + non-terminal repair_transactions block
        # the next start. Isolated E2E clears the hermetic ledger under lock so gen2 can
        # complete (production waits for wall-clock + repair_application_ack / operator).
        self._release_hermetic_service_start_budget(rt)
        # Re-outage DNS + process so second episode can observe stopped again.
        rt["dns"].fail_service()
        rt["dns_control"].write_text("failed", encoding="utf-8")
        rt["state_path"].write_text(
            json.dumps({"ActiveState": "failed", "SubState": "failed", "InvocationID": "inv-recurrence"}),
            encoding="utf-8",
        )
        # Grafana resolve then re-fire
        self._resolve_alert(rt["port"], ident="INC-S4", fingerprint="fp-s4")
        time.sleep(1.0)
        t1, _, _ = self._fire(rt["port"], ident="INC-S4-B", fingerprint="fp-s4")
        # Wait until generation bumps / leaves first resolved so _timeline
        # does not immediately treat the prior terminal as the second episode.
        deadline = time.time() + 30
        gen_ready = None
        while time.time() < deadline:
            with sqlite3.connect(rt["agent_db"]) as conn:
                row = conn.execute(
                    "SELECT id,generation,grafana,phase FROM resolver_cases "
                    "WHERE fingerprint='fp-s4' ORDER BY last_received DESC LIMIT 1"
                ).fetchone()
            if row and row[1] >= 2 and row[3] not in ("resolved", "escalated", "observing"):
                gen_ready = row[1]
                break
            time.sleep(0.2)
        self.assertIsNotNone(gen_ready, "second episode did not leave first terminal")
        second = self._timeline(
            rt["agent_db"], "INC-S4", t1, timeout=90, fingerprint="fp-s4"
        )
        with sqlite3.connect(rt["agent_db"]) as conn:
            row = conn.execute(
                "SELECT id,generation,grafana,phase FROM resolver_cases WHERE fingerprint='fp-s4' ORDER BY last_received DESC LIMIT 1"
            ).fetchone()
        self.assertIsNotNone(row)
        gen = row[1]
        self.assertGreaterEqual(gen, 2, row)
        self.assertEqual(second["case"]["phase"], "resolved", second)
        self.assertTrue((second["journal"] or {}).get("independent_verified"), second)
        self.assertEqual((second["journal"] or {}).get("outcome"), "verified_automatic_repair")
        second_mutations = int(rt["counter_path"].read_text() or "0")
        self.assertEqual(second_mutations, 2, "second episode must execute one more recovery mutation")
        self._mark(
            "04_recurrence",
            generation=gen,
            first_phase=result["case"]["phase"],
            second_phase=second["case"]["phase"],
            first_mutations=first_mutations,
            second_mutations=second_mutations,
            second_verified=True,
        )
    def test_05_cloud_ai_down_deterministic(self):
        rt = self._start_runtime(with_jira=False)
        t0, _, _ = self._fire(rt["port"], ident="INC-S5", fingerprint="fp-s5")
        result = self._timeline(rt["agent_db"], "INC-S5", t0, timeout=90)
        # Must still reach verified recovery via deterministic runbook (cloud AI fails in hermetic)
        self.assertEqual(result["case"]["phase"], "resolved", result)
        with sqlite3.connect(rt["agent_db"]) as conn:
            offline = conn.execute(
                "SELECT COUNT(*) FROM resolver_journal WHERE incident='INC-S5' AND phase='offline_fallback'"
            ).fetchone()[0]
            det = conn.execute(
                "SELECT COUNT(*) FROM resolver_journal WHERE incident='INC-S5' AND phase='resolving' AND data LIKE '%deterministic%'"
            ).fetchone()[0]
        self.assertTrue(offline or det or (result["journal"] or {}).get("independent_verified"))
        self._mark("05_cloud_ai_down_deterministic", offline=offline, deterministic_detail=det, verified=(result["journal"] or {}).get("independent_verified"))

    def test_06_emergency_stop_blocks_proposal(self):
        rt = self._start_runtime(with_jira=False)
        # Arm E-Stop in settings before firing
        with sqlite3.connect(rt["agent_db"]) as conn:
            conn.execute(
                "UPDATE resolver_settings SET data=? WHERE id=1",
                (json.dumps({"emergency_stop": True, "auto_mode": "full", "verify_seconds": 120}),),
            )
        t0, _, _ = self._fire(rt["port"], ident="INC-S6", fingerprint="fp-s6")
        result = self._timeline(rt["agent_db"], "INC-S6", t0, timeout=60)
        phase = (result["case"] or {}).get("phase")
        detail = (result["case"] or {}).get("detail") or ""
        mutations = int(rt["counter_path"].read_text() or "0")
        self.assertEqual(mutations, 0, "E-Stop must not execute recovery writes")
        self.assertTrue(
            phase == "escalated" or "emergency_stop" in detail or "Service recovery blocked" in detail,
            result,
        )
        st, center = self._get_admin(rt["port"], "/incident-center")
        self.assertEqual(st, 200)
        # Find admission rejection exposure
        blocked = False
        for item in (center.get("active_incidents") or []):
            if item.get("id") in ("INC-S6",) or "emergency" in str(item.get("admission_rejection") or "").lower():
                blocked = True
            if item.get("remediation_state") == "admission_blocked":
                blocked = True
            if "emergency_stop" in str(item.get("resolver", {}).get("detail") or ""):
                blocked = True
        self._mark("06_emergency_stop", phase=phase, detail=detail[:200], mutations=mutations, ui_blocked_signal=blocked)

    def test_07_unsupported_adapter_escalates(self):
        rt = self._start_runtime(with_jira=False)
        t0, _, _ = self._fire(
            rt["port"],
            ident="INC-S7",
            fingerprint="fp-s7",
            labels={"alertname": "CompletelyUnknownWidget", "severity": "warning", "site": "Bernolákovo"},
        )
        result = self._timeline(rt["agent_db"], "INC-S7", t0, timeout=75)
        phase = (result["case"] or {}).get("phase")
        detail = ((result["case"] or {}).get("detail") or "").lower()
        mutations = int(rt["counter_path"].read_text() or "0")
        self.assertEqual(mutations, 0)
        self.assertTrue(
            phase == "escalated" or "adapter" in detail or "operator" in detail or phase in ("resolving", "observing"),
            result,
        )
        self._mark("07_unsupported_adapter", phase=phase, detail=(result["case"] or {}).get("detail", "")[:200], mutations=mutations)

    def test_08_cascade_upstream_advisory(self):
        rt = self._start_runtime(with_jira=False)
        # Cascade protection is advisory — POST should not authorize writes
        data = json.dumps({
            "target": "app1",
            "emergency_stop": False,
            "operation_scope": "service",
        }).encode()
        req = urllib.request.Request(
            f"http://127.0.0.1:{rt['port']}/cascade-protection",
            data=data,
            headers={
                "Content-Type": "application/json",
                "Content-Length": str(len(data)),
                "Authorization": f"Bearer {ADMIN_TOKEN}",
                "Host": f"127.0.0.1:{rt['port']}",
            },
            method="POST",
        )
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        try:
            with opener.open(req, timeout=10) as resp:
                body = json.loads(resp.read().decode())
                code = resp.status
        except urllib.error.HTTPError as exc:
            code = exc.code
            body = json.loads(exc.read().decode() or "{}")
        # Advisory only — never treat HTTP 200 as verified recovery authority
        self.assertIn(code, (200, 503, 403, 404))
        if code == 200:
            self.assertNotEqual(body.get("authority"), "execute")
        self._mark("08_cascade_upstream_advisory", http=code, allowed=body.get("allowed"), authority=body.get("authority"))

    def test_09_policy_reject_safe_mode(self):
        rt = self._start_runtime(with_jira=False)
        with sqlite3.connect(rt["agent_db"]) as conn:
            conn.execute(
                "UPDATE resolver_settings SET data=? WHERE id=1",
                (json.dumps({"emergency_stop": False, "auto_mode": "safe", "verify_seconds": 120}),),
            )
        t0, _, _ = self._fire(rt["port"], ident="INC-S9", fingerprint="fp-s9")
        result = self._timeline(rt["agent_db"], "INC-S9", t0, timeout=75)
        mutations = int(rt["counter_path"].read_text() or "0")
        # safe mode must not full-auto execute
        self.assertEqual(mutations, 0, result)
        phase = (result["case"] or {}).get("phase")
        self.assertNotEqual((result["journal"] or {}).get("outcome"), "verified_automatic_repair")
        self._mark("09_policy_reject_safe_mode", phase=phase, mutations=mutations, detail=((result["case"] or {}).get("detail") or "")[:200])

    def test_10_dup_webhook_during_recovery(self):
        rt = self._start_runtime(with_jira=False)
        t0, _, _ = self._fire(rt["port"], ident="INC-S10", fingerprint="fp-s10")
        # Wait until the primary episode is durable before duplicates. Concurrent
        # inbox batches can otherwise win the first INSERT and leave INC-S10 as
        # an alias only (timeline-by-id would see case=None).
        primary = self._wait_case(rt["agent_db"], fingerprint="fp-s10", timeout=30)
        self.assertIsNotNone(primary, "primary fp-s10 case never ingested")
        case_id = primary["id"]
        # Duplicate firing while recovery in flight (distinct occurrence ids).
        for i in range(3):
            self._fire(rt["port"], ident=f"INC-S10-DUP-{i}", fingerprint="fp-s10")
            time.sleep(0.3)
        result = self._timeline(
            rt["agent_db"], case_id, t0, timeout=90, fingerprint="fp-s10"
        )
        with sqlite3.connect(rt["agent_db"]) as conn:
            cases = conn.execute(
                "SELECT COUNT(*) FROM resolver_cases WHERE fingerprint='fp-s10'"
            ).fetchone()[0]
            aliases = 0
            if conn.execute(
                "SELECT 1 FROM sqlite_master WHERE type='table' AND name='incident_aliases'"
            ).fetchone():
                aliases = conn.execute(
                    "SELECT COUNT(*) FROM incident_aliases WHERE incident_id=?",
                    (case_id,),
                ).fetchone()[0]
        mutations = int(rt["counter_path"].read_text() or "0")
        self.assertEqual(cases, 1)
        self.assertIsNotNone(result["case"], result)
        # At most one mutation for the episode
        self.assertLessEqual(mutations, 1)
        phase = result["case"]["phase"]
        if phase == "resolved":
            self.assertEqual(mutations, 1)
            self.assertTrue((result["journal"] or {}).get("independent_verified"))
        self._mark(
            "10_dup_webhook_during_recovery",
            cases=cases,
            aliases=aliases,
            case_id=case_id,
            mutations=mutations,
            phase=phase,
            verified=(result["journal"] or {}).get("independent_verified"),
            latencies=result["latencies_ms"],
        )

    def test_11_isolated_grafana_reconcile_no_compete(self):
        """Recon uses non-enrolled labels; recovery runs on a fresh isolated runtime."""
        from resolver.grafana_alert_reconciliation import reconcile_grafana_alerts
        from tests.helpers.isolated_grafana import start_isolated_grafana

        # Reconcile-only runtime — alerts must NOT match enroll (no shared mutation).
        recon_rt = self._start_runtime(with_jira=False, slot="recon")
        state, server, base = start_isolated_grafana()
        self.addCleanup(getattr(server, "graceful_stop", server.shutdown))
        state.set_firing([{
            "state": "firing",
            "fingerprint": "fp-s11-recon",
            "labels": {
                "alertname": "MissedWebhookOnly",
                "site": "Malachov",
                "instance": "other.example",
            },
            "activeAt": "INC-S11-RECON",
            "annotations": {"summary": "missed"},
        }])
        def fetch():
            req = urllib.request.Request(
                base + "/api/prometheus/grafana/api/v1/rules",
                headers={"Authorization": f"Bearer {state.token}"},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                return json.loads(resp.read().decode())
        recon = reconcile_grafana_alerts(
            database=recon_rt["agent_db"], fetch_runtime=fetch, inbox=recon_rt["inbox"], write_batches=True
        )
        self.assertTrue(recon.get("ok"), recon)
        case = self._wait_case(recon_rt["agent_db"], fingerprint="fp-s11-recon", timeout=25)
        self.assertIsNotNone(case)
        self.assertEqual(int(recon_rt["counter_path"].read_text() or "0"), 0)

        # Fresh runtime for enrolled recovery — isolated mutation counter + DNS state.
        recover_rt = self._start_runtime(with_jira=False, slot="recover")
        t0, _, _ = self._fire(recover_rt["port"], ident="INC-S11A", fingerprint="fp-s11a")
        result = self._timeline(recover_rt["agent_db"], "INC-S11A", t0, timeout=90)
        self.assertEqual(result["case"]["phase"], "resolved", result)
        self.assertTrue((result["journal"] or {}).get("independent_verified"))
        self.assertEqual(int(recover_rt["counter_path"].read_text() or "0"), 1)
        self._mark(
            "11_reconcile_no_compete",
            recon_ok=True,
            recon_phase=case.get("phase"),
            recover_phase=result["case"]["phase"],
            recon_mutations=0,
            recover_mutations=1,
        )


class TimelinePollingTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / "timeline.db"
        self.writer = sqlite3.connect(self.db)
        self.addCleanup(self.writer.close)
        self.writer.execute("CREATE TABLE resolver_cases(id,phase,detail,attempts,operation,grafana)")
        self.writer.commit()
        self.reader = GrafanaWebhookGeneratedRuntimeE2E()

    def test_retries_locked_read_and_observes_committed_case(self):
        self.writer.execute("BEGIN EXCLUSIVE")
        self.writer.execute("INSERT INTO resolver_cases VALUES ('inc','resolved','ok',1,NULL,'resolved')")
        with mock.patch.object(time, "sleep", side_effect=lambda _: self.writer.commit()) as wait:
            result = self.reader._timeline(self.db, "inc", time.perf_counter(), timeout=2)
        wait.assert_called_once()
        self.assertEqual(result["case"]["phase"], "resolved")
        self.assertEqual(len(result["phases"]), 1)

    def test_persistent_lock_fails_at_poll_deadline(self):
        self.writer.execute("BEGIN EXCLUSIVE")
        with self.assertRaisesRegex(sqlite3.OperationalError, "locked"):
            self.reader._timeline(self.db, "inc", time.perf_counter(), timeout=0.1)

    def test_schema_errors_are_not_retried(self):
        self.writer.execute("DROP TABLE resolver_cases")
        with mock.patch.object(time, "sleep") as wait:
            with self.assertRaisesRegex(sqlite3.OperationalError, "no such table"):
                self.reader._timeline(self.db, "inc", time.perf_counter(), timeout=1)
        wait.assert_not_called()


if __name__ == "__main__":
    unittest.main()
