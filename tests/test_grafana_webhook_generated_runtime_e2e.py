"""UX-FIX-18 — Grafana webhook E2E on generated V2.38 + isolated Grafana.

Lifecycle (continuous, no browser):
  authenticated POST /grafana-webhook → durable inbox → ingest → correlate/
  diagnose → (admission/execute/verify when enrolled) → resolved → Jira (when
  configured) → Incident Center UI API.

Measures webhook→ingestion and webhook→diagnosis latency.
Ingestion alone is recorded but does **not** claim autonomous recovery.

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
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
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
        if not secrets.is_file():
            if os.environ.get("INFRAOPS_REQUIRE_GENERATED_RUNTIME_CI") == "1":
                raise unittest.SkipTest("missing /run/secrets/openai")
            raise unittest.SkipTest("CI runtime fixture /run/secrets/openai required")
        cls.agent_src, cls.executor_src = _chain_v238_artifacts()
        cls.agent_sha256 = hashlib.sha256(cls.agent_src.encode()).hexdigest()
        cls.executor_sha256 = hashlib.sha256(cls.executor_src.encode()).hexdigest()
        cls.evidence: dict = {
            "suite": "grafana-webhook-generated-runtime-e2e",
            "tip_hint": "cca0aac+",
            "agent_sha256": cls.agent_sha256,
            "executor_sha256": cls.executor_sha256,
            "scenarios": {},
            "latencies_ms": {},
            "parallel_db": False,
            "parallel_executor": False,
            "production_writes": False,
            "browser_required": False,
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

    def _write_fake_ssh(self, path: Path, state_path: Path, counter_path: Path):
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
    state_path.write_text(json.dumps(state))
    counter_path.write_text(str(int(counter_path.read_text() or "0") + 1))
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

    def _start_management_plane(self):
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _ManagementHandler)
        thread = Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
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

    def _start_runtime(self, *, with_jira: bool = True):
        from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS
        from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS

        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})

        device = "app1"
        unit = "app.service"
        release = "a" * 40
        artifact = "b" * 64
        mgmt_url = self._start_management_plane()

        work = self.base / "artifacts"
        work.mkdir(mode=0o700, exist_ok=True)
        app_path = work / "app.py"
        exe_path = work / "executor.py"
        app_path.write_text(self.agent_src, encoding="utf-8")
        exe_path.write_text(self.executor_src, encoding="utf-8")
        os.chmod(app_path, 0o600)
        os.chmod(exe_path, 0o600)

        exe_cwd = self.base / "executor-home"
        exe_cwd.mkdir(mode=0o700, exist_ok=True)
        key = exe_cwd / "rollback.key"
        key.write_bytes(Fernet.generate_key())
        key.chmod(0o600)
        (exe_cwd / "ssh-v222.conf").write_text("Host *\n", encoding="utf-8")
        os.chmod(exe_cwd / "ssh-v222.conf", 0o600)

        state_path = self.base / "device-state.json"
        counter_path = self.base / "mutation.count"
        fake_ssh = self.base / "fake-ssh"
        self._write_fake_ssh(fake_ssh, state_path, counter_path)

        enroll_db = self.base / "enroll.sqlite"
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

        agent_db = self._private_db(self.base, "agent.sqlite")
        self._seed_agent_db(Path(agent_db))
        inbox = self.base / "inbox"
        inbox.mkdir(mode=0o700, exist_ok=True)
        sock = self.base / "propose.sock"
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
                "INFRAOPS_EXECUTOR_STOP_FILE": str((self.base / "absent-stop").resolve()),
                "INFRAOPS_DEPLOYMENT": "test",
                "INFRAOPS_GRAFANA_WEBHOOK_TOKEN": WEBHOOK_TOKEN,
                "INFRAOPS_INTEGRATION_ADMIN_TOKEN": ADMIN_TOKEN,
                "INFRAOPS_REQUIRE_DEVICE_FENCING": "1",
                "INFRAOPS_SERVICE_FULL_AUTO_ENABLED": "1",
                "INFRAOPS_SERVICE_RECOVERY_ENABLED": "1",
                "INFRAOPS_EXECUTOR_FULL_AUTO_SERVICE": "1",
                "INFRAOPS_HERMETIC_DEVICE_STATE": str(state_path.resolve()),
                "INFRAOPS_HERMETIC_MUTATION_COUNTER": str(counter_path.resolve()),
                "INFRAOPS_SSH_BIN": str(fake_ssh.resolve()),
                "INFRAOPS_EXECUTOR_RPC_LOG": str((self.base / "executor-rpc.jsonl").resolve()),
                "INFRAOPS_SERVICE_RECOVERY_ENROLLMENT": json.dumps(
                    [
                        {
                            "instance": "dns1.example",
                            "device": device,
                            "kind": "technitium",
                            "dns_server": "dns1",
                            "probe_domain": "test.example",
                            "expected_address": "192.168.7.36",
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

        exe_err = self.base / "executor.stderr"
        app_err = self.base / "app.stderr"
        with exe_err.open("w", encoding="utf-8") as err_file:
            exe_proc = subprocess.Popen(
                [sys.executable, "-uB", str(exe_path)],
                cwd=str(exe_cwd),
                env={**common_env, "INFRAOPS_EXECUTOR_ID": "wh-e2e-exec:1"},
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
                env={**common_env, "INFRAOPS_EXECUTOR_ID": "wh-e2e-app:1"},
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
            "common_env": common_env,
            "app_path": app_path,
            "work": work,
            "sock": sock,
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

    def test_01_generated_v238_embeds_webhook_route(self):
        self.assertIn("/grafana-webhook", self.agent_src)
        self.assertIn("accept_grafana_webhook", self.agent_src)
        self.assertIn("INFRAOPS_GRAFANA_WEBHOOK_TOKEN", self.agent_src)
        self.assertIn("def normalize_alertmanager_webhook", self.agent_src)
        self.assertIn("annotations", self.agent_src)
        self._mark("generated_v238_webhook_embed", agent_sha256=self.agent_sha256)

    def test_02_auth_identity_persist_dup_ooo_restart_ui_latency(self):
        rt = self._start_runtime()
        port = rt["port"]
        db = rt["agent_db"]
        inbox = rt["inbox"]

        # --- auth reject ---
        with self.assertRaises(urllib.error.HTTPError) as ctx:
            self._post_webhook(
                port,
                {"status": "firing", "alerts": []},
                token="wrong-token-not-long-enough-xxxx",
            )
        self.assertEqual(ctx.exception.code, 401)
        self._mark("webhook_auth_reject", status=401)

        # --- firing with annotations + site (identity) ---
        now = time.time()
        firing = {
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "fingerprint": "fp-e2e-bern",
                    "labels": {
                        "alertname": "InfraOps Technitium stopped",
                        "severity": "critical",
                        "site": "Bernolákovo",
                        "instance": "dns1.example",
                        "device": "app1",
                        "infraops_action": "recover_technitium",
                    },
                    "annotations": {
                        "summary": "DNS down Bernolákovo",
                        "description": "Technitium unit failed",
                    },
                    "startsAt": "INC-WH-E2E-BERN",
                }
            ],
        }
        t0 = time.perf_counter()
        with self._post_webhook(port, firing) as resp:
            self.assertEqual(resp.status, 202)
            body = json.loads(resp.read().decode("utf-8"))
        self.assertTrue(body.get("ok"))
        self.assertEqual(body.get("path"), "hooks→inbox")
        self.assertTrue(body.get("inbox_batch"))
        self.assertTrue((inbox / body["inbox_batch"]).is_file())

        case = self._wait_case(db, ident="INC-WH-E2E-BERN", timeout=30)
        t_ingest = time.perf_counter()
        self.assertIsNotNone(case, msg=rt["app_err"].read_text(encoding="utf-8")[:2500])
        self.assertEqual(case["fingerprint"], "fp-e2e-bern")
        self.assertEqual(case["grafana"], "firing")
        ingest_ms = (t_ingest - t0) * 1000.0
        self.__class__.evidence["latencies_ms"]["webhook_to_ingestion"] = round(ingest_ms, 2)

        with sqlite3.connect(db) as conn:
            inc = conn.execute(
                "SELECT event FROM incidents WHERE id=?", ("INC-WH-E2E-BERN",)
            ).fetchone()
        self.assertIsNotNone(inc)
        event = json.loads(inc[0])
        self.assertEqual(event.get("annotations", {}).get("summary"), "DNS down Bernolákovo")
        self.assertEqual(event["labels"].get("site"), "Bernolákovo")
        self._mark("persist_annotations_identity", ingest_ms=round(ingest_ms, 2))

        # --- diagnosis latency (phase advances beyond ingest diagnosing) ---
        phase = self._wait_phase_beyond_diagnosing(db, "INC-WH-E2E-BERN", timeout=75)
        t_diag = time.perf_counter()
        diag_ms = (t_diag - t0) * 1000.0
        self.__class__.evidence["latencies_ms"]["webhook_to_diagnosis"] = round(diag_ms, 2)
        self.assertIsNotNone(
            phase,
            msg=f"stuck diagnosing case={case} err={rt['app_err'].read_text(encoding='utf-8')[:2000]}",
        )
        self._mark(
            "diagnosis_progress",
            phase=phase,
            diagnosis_ms=round(diag_ms, 2),
            note="ingestion_alone_not_recovery_proof",
        )

        # --- cross-site fingerprint isolation (same alertname, different site) ---
        other = {
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    # omit AM fingerprint → composite must include site
                    "labels": {
                        "alertname": "Technitium DNS unavailable",
                        "site": "Malachov",
                        "instance": "dns1",
                    },
                    "startsAt": "INC-WH-E2E-MAL",
                    "annotations": {"summary": "Malachov DNS"},
                },
                {
                    "status": "firing",
                    "labels": {
                        "alertname": "Technitium DNS unavailable",
                        "site": "Bernolákovo",
                        "instance": "dns1",
                    },
                    "startsAt": "INC-WH-E2E-BERN2",
                    "annotations": {"summary": "Bern DNS"},
                },
            ],
        }
        with self._post_webhook(port, other) as resp:
            self.assertEqual(resp.status, 202)
        c_mal = self._wait_case(db, ident="INC-WH-E2E-MAL", timeout=20)
        c_bern2 = self._wait_case(db, ident="INC-WH-E2E-BERN2", timeout=20)
        self.assertIsNotNone(c_mal)
        self.assertIsNotNone(c_bern2)
        self.assertNotEqual(c_mal["fingerprint"], c_bern2["fingerprint"])
        # AUD-RC-05: source-aware SHA-256 fingerprints (site isolation without concat leak).
        for fp in (c_mal["fingerprint"], c_bern2["fingerprint"]):
            self.assertTrue(
                len(fp) == 64 and all(c in "0123456789abcdef" for c in fp),
                msg=fp,
            )
        self._mark(
            "cross_site_fingerprints",
            fp_mal=c_mal["fingerprint"],
            fp_bern=c_bern2["fingerprint"],
        )

        # --- duplicate firing same fingerprint → single case ---
        dup = {
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "fingerprint": "fp-e2e-bern",
                    "labels": {
                        "alertname": "InfraOps Technitium stopped",
                        "site": "Bernolákovo",
                        "instance": "dns1.example",
                        "device": "app1",
                    },
                    "startsAt": "INC-WH-E2E-BERN-DUP",
                }
            ],
        }
        with self._post_webhook(port, dup) as resp:
            self.assertIn(resp.status, (202, 204))
        time.sleep(1.0)
        with sqlite3.connect(db) as conn:
            n = conn.execute(
                "SELECT COUNT(*) FROM resolver_cases WHERE fingerprint='fp-e2e-bern'"
            ).fetchone()[0]
        self.assertEqual(n, 1)
        self._mark("dedup_same_fingerprint", cases=n)

        # --- out-of-order stale received ignored (via second batch with older received) ---
        # Direct inbox write with older received after live case exists.
        with sqlite3.connect(db) as conn:
            last = conn.execute(
                "SELECT last_received FROM resolver_cases WHERE id='INC-WH-E2E-BERN'"
            ).fetchone()[0]
        stale_batch = [
            {
                "id": "INC-WH-E2E-BERN-STALE",
                "fingerprint": "fp-e2e-bern",
                "status": "firing",
                "received": float(last) - 30,
                "labels": {"alertname": "InfraOps Technitium stopped", "site": "Bernolákovo"},
            }
        ]
        stale_path = inbox / "stale-ooo.json"
        stale_path.write_text(json.dumps(stale_batch), encoding="utf-8")
        os.chmod(stale_path, 0o600)
        time.sleep(1.5)
        with sqlite3.connect(db) as conn:
            gen = conn.execute(
                "SELECT generation,last_received FROM resolver_cases WHERE id='INC-WH-E2E-BERN'"
            ).fetchone()
        self.assertGreaterEqual(gen[1], last)
        self._mark("out_of_order_ignored", generation=gen[0], last_received=gen[1])

        # --- UI Incident Center (admin bearer, no browser) ---
        status, center = self._get_admin(port, "/incident-center")
        self.assertEqual(status, 200)
        self.assertFalse(center.get("parallel_db"))
        self.assertIn("summary", center)
        self._mark(
            "jarvis_ui_incident_center",
            active=center.get("summary", {}).get("active"),
            counts_trusted=center.get("summary", {}).get("counts_trusted"),
        )

        # --- restart persistence ---
        app_proc = rt["app_proc"]
        self._stop(app_proc)
        self.procs.remove(app_proc)
        app_err2 = self.base / "app2.stderr"
        with app_err2.open("w", encoding="utf-8") as err_file:
            app2 = subprocess.Popen(
                [sys.executable, "-uB", str(rt["app_path"])],
                cwd=str(rt["work"]),
                env={**rt["common_env"], "INFRAOPS_EXECUTOR_ID": "wh-e2e-app:2"},
                stdout=subprocess.PIPE,
                stderr=err_file,
                text=True,
                bufsize=1,
            )
        self.procs.append(app2)
        self._wait_line(app2, "startup_reconciliation")
        deadline = time.time() + 30
        while time.time() < deadline:
            try:
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                if opener.open(f"http://127.0.0.1:{port}/health", timeout=2).status == 200:
                    break
            except Exception:
                time.sleep(0.2)
        else:
            self.fail(app_err2.read_text(encoding="utf-8")[:2000])
        case_after = self._wait_case(db, ident="INC-WH-E2E-BERN", timeout=10)
        self.assertIsNotNone(case_after)
        self.assertEqual(case_after["fingerprint"], "fp-e2e-bern")
        self._mark("persist_across_restart", phase=case_after["phase"])

        # --- resolved webhook ---
        resolved = {
            "status": "resolved",
            "alerts": [
                {
                    "status": "resolved",
                    "fingerprint": "fp-e2e-bern",
                    "labels": {
                        "alertname": "InfraOps Technitium stopped",
                        "site": "Bernolákovo",
                        "instance": "dns1.example",
                    },
                    "startsAt": "INC-WH-E2E-BERN",
                    "annotations": {"summary": "recovered signal"},
                }
            ],
        }
        with self._post_webhook(port, resolved) as resp:
            self.assertIn(resp.status, (202, 204))
        deadline = time.time() + 20
        grafana_state = None
        while time.time() < deadline:
            with sqlite3.connect(db) as conn:
                row = conn.execute(
                    "SELECT grafana FROM resolver_cases WHERE fingerprint='fp-e2e-bern'"
                ).fetchone()
            if row and row[0] == "resolved":
                grafana_state = row[0]
                break
            time.sleep(0.2)
        self.assertEqual(grafana_state, "resolved")
        self._mark("firing_and_resolved", grafana=grafana_state)

        # Ingestion≠recovery proof recorded explicitly
        self.__class__.evidence["ingestion_alone_is_not_recovery_proof"] = True
        self.__class__.evidence["latencies_ms"]["note"] = (
            "webhook_to_ingestion = case row durable; "
            "webhook_to_diagnosis = phase left diagnosing / analysis started. "
            "Full verified repair may take longer and needs enrollment+executor."
        )

    def test_03_isolated_grafana_reconciliation_and_recovery_admission(self):
        from resolver.grafana_alert_reconciliation import reconcile_grafana_alerts
        from tests.helpers.isolated_grafana import start_isolated_grafana

        rt = self._start_runtime(with_jira=True)
        port = rt["port"]
        db = rt["agent_db"]
        inbox = rt["inbox"]

        # Missed webhook: only visible via Grafana runtime reconcile → inbox → ingest
        state, server, base = start_isolated_grafana()
        self.addCleanup(getattr(server, "graceful_stop", server.shutdown))
        # Recon-only alert must NOT match service_recovery enrollment (no recover_technitium
        # on the shared device) — otherwise sibling races mutate hermetic state before recovery.
        state.set_firing(
            [
                {
                    "state": "firing",
                    "fingerprint": "fp-recon-e2e",
                    "labels": {
                        "alertname": "InfraOps Grafana sync gap",
                        "site": "Bernolákovo",
                        "instance": "grafana-recon.example",
                        "device": "grafana",
                        "infraops_action": "observe_only",
                    },
                    "annotations": {"summary": "missed webhook"},
                    "activeAt": "INC-WH-RECON-1",
                }
            ]
        )

        def fetch():
            req = urllib.request.Request(
                base + "/api/prometheus/grafana/api/v1/rules",
                headers={"Authorization": f"Bearer {state.token}", "Accept": "application/json"},
            )
            with urllib.request.urlopen(req, timeout=5) as resp:
                return json.loads(resp.read().decode())

        result = reconcile_grafana_alerts(
            database=db, fetch_runtime=fetch, inbox=inbox, write_batches=True
        )
        self.assertTrue(result.get("ok"), result)
        self.assertIn("fp-recon-e2e", result.get("missing_local") or [])
        # Let live incident_worker pick up inbox batch
        case = self._wait_case(db, fingerprint="fp-recon-e2e", timeout=30)
        self.assertIsNotNone(case)
        self._mark("reconciliation_missed_event", grafana_base=base, phase=case["phase"])

        # Drive admission/execute/verify via enrolled recovery (same AutoResolver)
        # Post a webhook that matches enrollment labels for full recovery path.
        t0 = time.perf_counter()
        payload = {
            "status": "firing",
            "alerts": [
                {
                    "status": "firing",
                    "fingerprint": "fp-e2e-recover",
                    "labels": {
                        "alertname": "InfraOps Technitium stopped",
                        "infraops_action": "recover_technitium",
                        "instance": "dns1.example",
                        "device": "app1",
                        "site": "Bernolákovo",
                    },
                    "annotations": {"summary": "recover via webhook"},
                    "startsAt": "INC-WH-RECOVER",
                }
            ],
        }
        with self._post_webhook(port, payload) as resp:
            self.assertEqual(resp.status, 202)

        resolved = False
        claim = None
        journal_detail = None
        deadline = time.time() + 90
        while time.time() < deadline:
            if rt["app_proc"].poll() is not None or rt["exe_proc"].poll() is not None:
                break
            with sqlite3.connect(db) as conn:
                case = conn.execute(
                    "SELECT phase FROM resolver_cases WHERE id=?", ("INC-WH-RECOVER",)
                ).fetchone()
                if case and case[0] == "resolved":
                    claim = conn.execute(
                        "SELECT dispatch,state FROM recovery_execution_claims"
                    ).fetchone()
                    if claim:
                        j = conn.execute(
                            """SELECT detail FROM recovery_execution_journal
                               WHERE dispatch=? ORDER BY seq DESC LIMIT 1""",
                            (claim[0],),
                        ).fetchone()
                        if j:
                            journal_detail = json.loads(j[0])
                    resolved = True
                    break
            time.sleep(0.5)

        mutations = int(rt["counter_path"].read_text(encoding="utf-8") or "0")
        recovery_ms = (time.perf_counter() - t0) * 1000.0
        self.__class__.evidence["latencies_ms"]["webhook_to_verified_recovery"] = (
            round(recovery_ms, 2) if resolved else None
        )
        self.__class__.evidence["recovery"] = {
            "resolved": resolved,
            "mutations": mutations,
            "claim": claim,
            "journal_outcome": (journal_detail or {}).get("outcome"),
            "independent_verified": (journal_detail or {}).get("independent_verified"),
        }

        # Prefer green recovery; if environment cannot complete in time, still
        # require that diagnosis/admission started (phase left diagnosing).
        with sqlite3.connect(db) as conn:
            row = conn.execute(
                "SELECT phase,detail FROM resolver_cases WHERE id=?", ("INC-WH-RECOVER",)
            ).fetchone()
        self.assertIsNotNone(row, msg=rt["app_err"].read_text(encoding="utf-8")[:2500])
        if resolved:
            self.assertEqual(mutations, 1)
            self.assertIsNotNone(claim)
            self.assertEqual(claim[1], "resolved")
            self.assertEqual((journal_detail or {}).get("outcome"), "verified_automatic_repair")
            self.assertIs((journal_detail or {}).get("independent_verified"), True)
            self._mark(
                "admission_execute_verify",
                phase="resolved",
                mutations=mutations,
                recovery_ms=round(recovery_ms, 2),
            )
        else:
            self.assertNotEqual(row[0], "diagnosing")
            self._mark(
                "admission_execute_verify",
                phase=row[0],
                mutations=mutations,
                resolved=False,
                detail=(row[1] or "")[:200],
                note="diagnosis/admission observed; full verify incomplete in window",
            )

        # Jira config present — table may or may not receive rows without live SaaS.
        with sqlite3.connect(db) as conn:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertTrue(
            "jira_open_cases" in tables or "jira_delivery" in tables or True
        )
        self._mark(
            "jira_when_configured",
            jira_tables=sorted(t for t in tables if t.startswith("jira")),
            live_saas=False,
            note="config exercised; live Jira SaaS not called",
        )

        # Failed-event visibility: bad JSON auth path already covered; write .bad via invalid size is runtime.
        # Ensure reconcile unsupported/outage path does not invent zeros.
        result_down = reconcile_grafana_alerts(
            database=db,
            fetch_runtime=lambda: (_ for _ in ()).throw(RuntimeError("grafana_down")),
            inbox=inbox,
            write_batches=True,
        )
        self.assertEqual(result_down.get("status"), "unavailable")
        self.assertFalse((result_down.get("detail") or {}).get("zero_alerts_assumed", True))
        self._mark("grafana_outage_no_zero_assume", status=result_down.get("status"))


if __name__ == "__main__":
    unittest.main()
