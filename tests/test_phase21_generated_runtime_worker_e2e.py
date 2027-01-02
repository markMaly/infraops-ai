"""PR21-AUD-007: generated app.py + executor.py continuous worker recovery.

Starts real upgrade-chain artifacts as OS processes (PYTHONPATH empty),
ingests a firing alert via the inbox, and waits for the live incident_worker
loop to drive enrollment-gated recovery to verified resolution.

Primary success is durable ledger evidence + exactly one hermetic mutation —
the test never calls resolver_service_tick / full_auto_service_dispatch /
production_service_write / decide as the success driver.

PRODUCTION_* stay empty. No NUC deploy / physical writes.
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
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from cryptography.fernet import Fernet

ROOT = Path(__file__).resolve().parents[1]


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


class Phase21GeneratedRuntimeWorkerE2E(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        tests_dir = str(ROOT / "tests")
        if tests_dir not in sys.path:
            sys.path.insert(0, tests_dir)
        import test_v237_production_artifact_acceptance as artifact

        cls._chain = staticmethod(artifact._chain_v237_artifacts)
        cls._private_db = staticmethod(artifact._private_db)
        cls.agent_src, cls.executor_src = artifact._chain_v237_artifacts()
        cls.agent_sha256 = hashlib.sha256(cls.agent_src.encode()).hexdigest()
        cls.executor_sha256 = hashlib.sha256(cls.executor_src.encode()).hexdigest()

    def setUp(self):
        secrets = Path("/run/secrets/openai")
        if not secrets.is_file():
            if os.environ.get("INFRAOPS_REQUIRE_GENERATED_RUNTIME_CI") == "1":
                self.fail("mandatory generated-runtime CI fixtures missing: /run/secrets/openai")
            self.skipTest("CI runtime fixture /run/secrets/openai required")
        self.tmp = tempfile.TemporaryDirectory(prefix="infraops-p21-runtime-", ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        self.base = Path(self.tmp.name)
        os.chmod(self.base, 0o700)
        self.evidence = {
            "agent_sha256": self.agent_sha256,
            "executor_sha256": self.executor_sha256,
            "pids": {},
            "mutation_count": None,
            "outcome": None,
        }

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
                {
                    "ActiveState": "failed",
                    "SubState": "failed",
                    "InvocationID": "inv-before",
                }
            ),
            encoding="utf-8",
        )
        counter_path.write_text("0", encoding="utf-8")

    def _start_management_plane(self):
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), _ManagementHandler)
        port = httpd.server_address[1]
        thread = Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        return f"http://127.0.0.1:{port}/health"

    def _seed_agent_db(self, db: Path):
        with sqlite3.connect(db) as conn:
            # Avoid WAL/shm sidecars with loose umask — trusted_agent_database
            # requires every sidecar to be UID-owned mode 0600.
            conn.execute("PRAGMA journal_mode=DELETE")
            conn.executescript(
                """
                CREATE TABLE IF NOT EXISTS resolver_settings(
                    id INTEGER PRIMARY KEY, data TEXT NOT NULL);
                """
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
                        "suite": "phase21-generated-runtime",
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

    def test_generated_app_and_executor_worker_resolves_with_one_mutation(self):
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
        work.mkdir(mode=0o700)
        app_path = work / "app.py"
        exe_path = work / "executor.py"
        app_path.write_text(self.agent_src, encoding="utf-8")
        exe_path.write_text(self.executor_src, encoding="utf-8")
        os.chmod(app_path, 0o600)
        os.chmod(exe_path, 0o600)

        exe_cwd = self.base / "executor-home"
        exe_cwd.mkdir(mode=0o700)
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
        enroll_db.touch()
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
        inbox.mkdir(mode=0o700)
        sock = self.base / "propose.sock"
        # Handler.valid() allowlists Host localhost/127.0.0.1:8090 only.
        port = 8090

        os.umask(0o077)
        common_env = os.environ.copy()
        # Do not inherit a host/org shadow bind into generated app/executor children.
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
                "INFRAOPS_JIRA_ENABLED": "0",
                "INFRAOPS_REQUIRE_DEVICE_FENCING": "1",
                "INFRAOPS_SERVICE_FULL_AUTO_ENABLED": "1",
                "INFRAOPS_SERVICE_RECOVERY_ENABLED": "1",
                "INFRAOPS_EXECUTOR_FULL_AUTO_SERVICE": "1",
                "INFRAOPS_HERMETIC_DEVICE_STATE": str(state_path.resolve()),
                "INFRAOPS_HERMETIC_MUTATION_COUNTER": str(counter_path.resolve()),
                "INFRAOPS_SSH_BIN": str(fake_ssh.resolve()),
                "INFRAOPS_SSH_ISOLATED_TEST": "1",
                "INFRAOPS_EXECUTOR_RPC_LOG": str((self.base / "executor-rpc.jsonl").resolve()),
                # Technitium path: inactive unit + DNS timeout ⇒ stopped (ubuntu
                # remaps stopped→unknown without an unhealthy app probe).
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

        exe_err = self.base / "executor.stderr"
        app_err = self.base / "app.stderr"
        with exe_err.open("w", encoding="utf-8") as err_file:
            exe_proc = subprocess.Popen(
                [sys.executable, "-uB", str(exe_path)],
                cwd=str(exe_cwd),
                env={**common_env, "INFRAOPS_EXECUTOR_ID": "phase21-runtime-exec:1"},
                stdout=subprocess.PIPE,
                stderr=err_file,
                text=True,
                bufsize=1,
            )
        self.addCleanup(lambda: self._stop(exe_proc))
        self._wait_line(exe_proc, "executor_listening")
        self.evidence["pids"]["executor"] = exe_proc.pid
        self.assertTrue(sock.exists())

        with app_err.open("w", encoding="utf-8") as err_file:
            app_proc = subprocess.Popen(
                [sys.executable, "-uB", str(app_path)],
                cwd=str(work),
                env={**common_env, "INFRAOPS_EXECUTOR_ID": "phase21-runtime-app:1"},
                stdout=subprocess.PIPE,
                stderr=err_file,
                text=True,
                bufsize=1,
            )
        self.addCleanup(lambda: self._stop(app_proc))
        self.evidence["pids"]["app"] = app_proc.pid
        self._wait_line(app_proc, "startup_reconciliation")

        deadline = time.time() + 45
        health = None
        while time.time() < deadline:
            try:
                opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
                resp = opener.open(f"http://127.0.0.1:{port}/health", timeout=2)
                if resp.status == 200:
                    health = json.loads(resp.read().decode())
                    break
            except Exception:
                time.sleep(0.2)
        self.assertIsNotNone(health, msg=app_err.read_text(encoding="utf-8")[:2000])
        self.assertEqual(health.get("status"), "ok")
        app_environ = Path(f"/proc/{app_proc.pid}/environ").read_bytes().split(b"\x00")
        self.assertTrue(
            any(
                row.startswith(b"INFRAOPS_EXECUTOR_PROPOSE_SOCK=")
                and str(sock.resolve()).encode() in row
                for row in app_environ
            ),
            msg="app process missing propose sock env",
        )

        # Prove executor observe path before relying on the worker loop.
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as probe:
            probe.settimeout(10)
            probe.connect(str(sock))
            probe.sendall(b'{"_ui":"ssh_host_status","device":"app1"}\n')
            observe_probe = json.loads(probe.makefile("rb").readline(1048576))
        self.assertEqual(observe_probe.get("device"), "app1", observe_probe)
        self.assertEqual(observe_probe.get("exit_code"), 0, observe_probe)
        self.assertEqual(observe_probe.get("unit"), unit, observe_probe)
        self.assertEqual(
            (observe_probe.get("service") or {}).get("ActiveState"),
            "failed",
            observe_probe,
        )

        now = time.time()
        event = {
            "id": "INC-P21-RUNTIME",
            "fingerprint": "fp-p21-runtime",
            "status": "firing",
            "received": now,
            "labels": {
                "alertname": "InfraOps Technitium stopped",
                "infraops_action": "recover_technitium",
                "instance": "dns1.example",
                "device": device,
            },
        }
        batch = inbox / "1.json"
        batch.write_text(json.dumps([event]), encoding="utf-8")
        os.chmod(batch, 0o600)

        resolved = False
        claim = None
        journal = None
        deadline = time.time() + 90
        while time.time() < deadline:
            if app_proc.poll() is not None or exe_proc.poll() is not None:
                break
            with sqlite3.connect(agent_db) as db:
                case = db.execute(
                    "SELECT phase FROM resolver_cases WHERE id=?",
                    ("INC-P21-RUNTIME",),
                ).fetchone()
                if case and case[0] == "resolved":
                    claim = db.execute(
                        "SELECT dispatch,state FROM recovery_execution_claims"
                    ).fetchone()
                    if claim:
                        journal = db.execute(
                            """SELECT detail FROM recovery_execution_journal
                               WHERE dispatch=? ORDER BY seq DESC LIMIT 1""",
                            (claim[0],),
                        ).fetchone()
                    resolved = True
                    break
            time.sleep(0.5)

        mutations = int(counter_path.read_text(encoding="utf-8") or "0")
        self.evidence["mutation_count"] = mutations
        self.evidence["outcome"] = "resolved" if resolved else "incomplete"
        with sqlite3.connect(agent_db) as db:
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            case_row = (
                db.execute(
                    "SELECT phase,detail,attempts,operation FROM resolver_cases WHERE id=?",
                    ("INC-P21-RUNTIME",),
                ).fetchone()
                if "resolver_cases" in tables
                else None
            )
            journal_tail = (
                db.execute(
                    "SELECT phase,substr(data,1,180) FROM resolver_journal ORDER BY ts DESC LIMIT 12"
                ).fetchall()
                if "resolver_journal" in tables
                else None
            )
            reservations = (
                db.execute(
                    "SELECT target,dispatch,state FROM recovery_reservations"
                ).fetchall()
                if "recovery_reservations" in tables
                else None
            )
            claim_rows = (
                db.execute(
                    "SELECT dispatch,state,operation FROM recovery_execution_claims"
                ).fetchall()
                if "recovery_execution_claims" in tables
                else None
            )
        from resolver.executor_guard import executor_dispatch_fence

        fence_ok = None
        if reservations:
            fence_ok = executor_dispatch_fence(
                reservations[0][0], reservations[0][1], database=str(Path(agent_db).resolve())
            )
        self.evidence["case"] = case_row
        self.evidence["journal_tail"] = journal_tail
        self.evidence["reservations"] = reservations
        self.evidence["claims"] = claim_rows
        self.evidence["fence_ok"] = fence_ok
        evidence_path = Path(
            os.environ.get(
                "INFRAOPS_GENERATED_RUNTIME_EVIDENCE",
                str(self.base / "generated-runtime-evidence.json"),
            )
        )
        evidence_path.write_text(json.dumps(self.evidence, sort_keys=True, indent=2, default=str), encoding="utf-8")

        app_err_text = app_err.read_text(encoding="utf-8")[:3000]
        exe_err_text = exe_err.read_text(encoding="utf-8")[:3000]
        sock_in_app = "INFRAOPS_EXECUTOR_PROPOSE_SOCK" in app_path.read_text(encoding="utf-8")
        rpc_log = (self.base / "executor-rpc.jsonl")
        rpc_tail = rpc_log.read_text(encoding="utf-8")[-2500:] if rpc_log.is_file() else ""
        self.assertTrue(
            resolved,
            msg=(
                f"case not resolved mutations={mutations} case={case_row!r} "
                f"reservations={reservations!r} claims={claim_rows!r} fence_ok={fence_ok!r} "
                f"journal={journal_tail!r} sock_patched={sock_in_app} "
                f"rpc_log={rpc_tail!r} app_err={app_err_text!r} exe_err={exe_err_text!r}"
            ),
        )
        self.assertEqual(mutations, 1, self.evidence)
        self.assertIsNotNone(claim)
        self.assertEqual(claim[1], "resolved")
        detail = json.loads(journal[0])
        self.assertEqual(detail.get("outcome"), "verified_automatic_repair")
        self.assertIs(detail.get("independent_verified"), True)
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})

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


if __name__ == "__main__":
    unittest.main()
