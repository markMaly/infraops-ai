"""P0.4/P0.5 — real package-native production E2E (no mock-only substitution).

Runs actual agent HTTP + executor propose.sock processes against an anonymized
V2.37 SQLite fixture. Builds remount Docker context; builds/runs the image when
Docker is available (CI). Never enables physical writes, never clears E-Stop,
never auto-deploys / NUC-applies.
"""
from __future__ import annotations

import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FIXTURE_SQL = ROOT / "tests" / "fixtures" / "v2381" / "anonymized_v237_agent.sql"


def _docker_available() -> bool:
    return shutil.which("docker") is not None and subprocess.call(
        ["docker", "info"],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    ) == 0


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(("127.0.0.1", 0))
        return int(sock.getsockname()[1])


def _seed_db(path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if path.exists():
        path.unlink()
    with sqlite3.connect(str(path)) as db:
        db.executescript(FIXTURE_SQL.read_text(encoding="utf-8"))
        db.commit()
    os.chmod(path, 0o600)


class V2381PackageNativeHttpE2E(unittest.TestCase):
    def test_real_http_health_ready_workers_migrations(self):
        """Full-runtime remount E2E via Handler only (no agent_main worker storm).

        Exact health payload is ``{"status":"ok","version":"2.38.1"}`` — package-native
        stub fields (``package_native``, embedded ``workers``) are intentionally absent.
        """
        from http.server import ThreadingHTTPServer

        from resolver.bootstrap import agent_handler as ah
        from resolver.bootstrap.runtime_loader import (
            ensure_runtime_materialized,
            reset_runtime_caches,
        )

        port = _free_port()
        with tempfile.TemporaryDirectory(prefix="v2381-e2e-") as tmp:
            tmp_path = Path(tmp)
            db = (tmp_path / "agent.sqlite").resolve()
            _seed_db(db)
            runtime = Path(
                os.environ.get("INFRAOPS_V2381_RUNTIME_DIR")
                or (ROOT / "build" / "v2381-runtime")
            )
            os.environ["INFRAOPS_V2381_RUNTIME_DIR"] = str(runtime)
            os.environ["INFRAOPS_AGENT_STOP_DATABASE"] = str(db)
            os.environ["INFRAOPS_AGENT_DATABASE"] = str(db)
            os.environ["INFRAOPS_ALLOW_PHYSICAL_WRITES"] = "0"
            os.environ["INFRAOPS_OPERATING_MODE"] = "shadow"
            os.environ["INFRAOPS_AGENT_DATABASE_UID"] = str(os.getuid())
            os.environ["INFRAOPS_AGENT_HTTP_PORT"] = str(port)
            reset_runtime_caches()
            ensure_runtime_materialized(runtime)
            # Drop module-level Handler cache so DB env is picked up.
            ah._WRAPPED = None  # noqa: SLF001
            handler = ah.resolve_handler()
            httpd = ThreadingHTTPServer(("127.0.0.1", port), handler)
            thread = threading.Thread(target=httpd.serve_forever, daemon=True)
            thread.start()
            try:
                with urllib.request.urlopen(
                    f"http://127.0.0.1:{port}/health", timeout=3
                ) as resp:
                    body = json.loads(resp.read().decode())
                self.assertEqual(body.get("status"), "ok")
                self.assertEqual(body.get("version"), "2.38.1")
                # Full runtime health is intentionally minimal (not the stub package_native shape).
                self.assertNotIn("package_native", body)
                # /ready public probe (auth_required detail OK under E-Stop).
                try:
                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/ready", timeout=2
                    ) as resp:
                        ready = json.loads(resp.read().decode())
                except urllib.error.HTTPError as exc:
                    ready = json.loads(exc.read().decode())
                self.assertIn("ready", ready)
                self.assertEqual(ready.get("version"), "2.38.1")
                # CF enrollment endpoint responds (fail-closed without Access config).
                try:
                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/v1/cloudflare/enrollment", timeout=2
                    ) as resp:
                        cf = json.loads(resp.read().decode())
                except urllib.error.HTTPError as exc:
                    cf = json.loads(exc.read().decode())
                self.assertTrue(
                    "cloudflare" in cf
                    or "error" in cf
                    or "enrollment" in json.dumps(cf).lower(),
                    cf,
                )
                # Fixture migrations / baseline tables present.
                with sqlite3.connect(str(db)) as conn:
                    tables = {
                        r[0]
                        for r in conn.execute(
                            "SELECT name FROM sqlite_master WHERE type='table'"
                        )
                    }
                self.assertTrue(
                    "resolver_heartbeat" in tables or "settings" in tables,
                    tables,
                )
            finally:
                httpd.shutdown()


class V2381ExecutorAclE2E(unittest.TestCase):
    def test_socket_ready_peercred_authz_and_unauthorized(self):
        with tempfile.TemporaryDirectory(prefix="v2381-acl-") as tmp:
            tmp_path = Path(tmp)
            sock_path = str((tmp_path / "propose.sock").resolve())
            db = (tmp_path / "agent.sqlite").resolve()
            _seed_db(db)
            # Keep E-Stop on — write ops must be denied even for authorized peers.
            env = os.environ.copy()
            env.update(
                {
                    "PYTHONPATH": str(ROOT),
                    "INFRAOPS_EXECUTOR_PROPOSE_SOCK": sock_path,
                    "INFRAOPS_ALLOW_NONROOT_EXECUTOR": "1",
                    "INFRAOPS_AGENT_STOP_DATABASE": str(db),
                    "INFRAOPS_AGENT_DATABASE": str(db),
                    "INFRAOPS_AGENT_DATABASE_UID": str(os.getuid()),
                    "INFRAOPS_ALLOW_PHYSICAL_WRITES": "0",
                    "INFRAOPS_OPERATING_MODE": "shadow",
                }
            )
            proc = subprocess.Popen(
                [sys.executable, "-B", "-m", "resolver.bootstrap.executor_main"],
                cwd=str(ROOT),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            try:
                deadline = time.time() + 10
                while time.time() < deadline and not Path(sock_path).exists():
                    if proc.poll() is not None:
                        out = proc.stdout.read() if proc.stdout else ""
                        self.fail(f"executor exited early: {proc.returncode}\n{out}")
                    time.sleep(0.05)
                self.assertTrue(Path(sock_path).exists(), "propose.sock not ready")
                mode = Path(sock_path).stat().st_mode & 0o777
                self.assertEqual(mode, 0o600)

                def rpc(payload: dict) -> dict:
                    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    try:
                        client.connect(sock_path)
                        client.sendall((json.dumps(payload) + "\n").encode())
                        raw = client.makefile("rb").readline(65536)
                        return json.loads(raw.decode())
                    finally:
                        client.close()

                # Authorized peer (same UID) — E-Stop still blocks writes.
                denied = rpc({"_ui": "full_auto_service_start", "device": "fixture"})
                self.assertTrue(
                    "emergency_stop" in json.dumps(denied)
                    or denied.get("error") == "emergency_stop_or_quarantine"
                    or denied.get("status") == "blocked",
                    denied,
                )

                # Unauthorized: temporarily break allowlist.
                bad_env_uid = str(os.getuid() + 99999)
                # Peer auth uses env read at call time inside executor process — restart
                # with wrong UID allowlist to assert unauthorized path.
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()

            # Second process: wrong peer UID allowlist → unauthorized.
            env["INFRAOPS_AGENT_DATABASE_UID"] = str(os.getuid() + 424242)
            env.pop("INFRAOPS_EXECUTOR_PEER_UIDS", None)
            sock_path2 = str((tmp_path / "propose2.sock").resolve())
            env["INFRAOPS_EXECUTOR_PROPOSE_SOCK"] = sock_path2
            proc2 = subprocess.Popen(
                [sys.executable, "-B", "-m", "resolver.bootstrap.executor_main"],
                cwd=str(ROOT),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            try:
                deadline = time.time() + 10
                while time.time() < deadline and not Path(sock_path2).exists():
                    if proc2.poll() is not None:
                        out = proc2.stdout.read() if proc2.stdout else ""
                        self.fail(f"executor2 exited early: {proc2.returncode}\n{out}")
                    time.sleep(0.05)
                client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    client.connect(sock_path2)
                    client.sendall(b'{"_ui":"list"}\n')
                    raw = client.makefile("rb").readline(65536)
                    resp = json.loads(raw.decode())
                finally:
                    client.close()
                self.assertEqual(resp.get("error"), "peer_unauthorized")
            finally:
                proc2.terminate()
                try:
                    proc2.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc2.kill()

    def test_bind_survives_restart(self):
        from resolver.bootstrap.executor_main import bind_propose_socket

        with tempfile.TemporaryDirectory() as tmp:
            path = str(Path(tmp) / "propose.sock")
            s1 = bind_propose_socket(path)
            s1.close()
            # Restart / reboot simulation: rebind same path.
            s2 = bind_propose_socket(path)
            try:
                self.assertEqual(Path(path).stat().st_mode & 0o777, 0o600)
            finally:
                s2.close()


class V2381RemountImageE2E(unittest.TestCase):
    def test_materialize_and_optional_docker_build(self):
        from scripts import v2381_package_remount as remount

        with tempfile.TemporaryDirectory(prefix="v2381-img-") as tmp:
            ctx = Path(tmp) / "ctx"
            meta = remount.materialize(ctx, lock=ROOT / "requirements-integrations.lock.txt")
            self.assertFalse(meta["exact_rebuild"])
            self.assertFalse(meta["overwrites_f98a2ed9"])
            dockerfile = (ctx / "Dockerfile").read_text(encoding="utf-8")
            # Fail-hard: no || true on pip install / dependency lines.
            for line in dockerfile.splitlines():
                if "pip install" in line or "requirements.txt" in line:
                    self.assertNotIn("|| true", line)
            self.assertNotIn("2>/dev/null || true", dockerfile)
            self.assertIn('CMD ["-m", "resolver.bootstrap.agent_main"]', dockerfile)
            self.assertNotIn("--check-import-safe", dockerfile.split("CMD", 1)[-1])

            evidence = {
                "materialize": meta,
                "docker_available": _docker_available(),
                "image_build": None,
                "image_run_health": None,
            }
            if _docker_available():
                tag = "infraops-ai:2.38.1-remount-ci"
                build = subprocess.run(
                    ["docker", "build", "-t", tag, str(ctx)],
                    capture_output=True,
                    text=True,
                    timeout=600,
                )
                evidence["image_build"] = {
                    "returncode": build.returncode,
                    "stdout_tail": build.stdout[-2000:],
                    "stderr_tail": build.stderr[-2000:],
                }
                self.assertEqual(build.returncode, 0, build.stderr[-2000:])
                # Run import-safe preflight inside image (no DB mounted).
                run = subprocess.run(
                    [
                        "docker",
                        "run",
                        "--rm",
                        "--user",
                        "10001:10001",
                        tag,
                        "-m",
                        "resolver.bootstrap.agent_main",
                        "--check-import-safe",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=120,
                )
                evidence["image_run_health"] = {
                    "returncode": run.returncode,
                    "stdout": run.stdout[-1000:],
                    "stderr": run.stderr[-1000:],
                }
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
            else:
                self.skipTest("docker unavailable in this environment — CI must build image")

            # Always write local evidence artifact path for operators.
            out = Path(os.environ.get("V2381_E2E_EVIDENCE") or (tmp_path := Path(tmp)) / "evidence.json")
            out.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")


class V2381DispatchIntegration(unittest.TestCase):
    def test_package_dispatch_without_env_module(self):
        secret = Path("/run/secrets/openai")
        if not secret.is_file():
            subprocess.run(["sudo", "mkdir", "-p", "/run/secrets"], check=False)
            subprocess.run(
                ["bash", "-lc", "echo ci-fixture | sudo tee /run/secrets/openai >/dev/null"],
                check=True,
            )
            subprocess.run(
                ["sudo", "chown", f"{os.getuid()}:{os.getgid()}", "/run/secrets/openai"],
                check=False,
            )
        runtime = ROOT / "build" / "v2381-runtime"
        os.environ["INFRAOPS_V2381_RUNTIME_DIR"] = str(runtime)
        os.environ.setdefault("OPENAI_MODEL", "gpt-test")
        db = runtime / "history.db"
        db.parent.mkdir(parents=True, exist_ok=True)
        if not db.is_file():
            db.touch()
            os.chmod(db, 0o600)
        os.environ["INFRAOPS_AGENT_DATABASE"] = str(db.resolve())
        from resolver.bootstrap.runtime_loader import ensure_runtime_materialized, reset_runtime_caches
        from resolver.bootstrap.executor_dispatch import dispatch
        from resolver.bootstrap import executor_main as em

        reset_runtime_caches()
        ensure_runtime_materialized(runtime)
        os.environ.pop("INFRAOPS_EXECUTOR_DISPATCH_MODULE", None)
        fn = em.resolve_dispatch()
        self.assertTrue(callable(fn))
        missing = dispatch({"_ui": "no_such_op_ever"})
        self.assertNotEqual(missing.get("status"), "ok")
        self.assertNotIn("ui_bridge_noop", json.dumps(missing))


if __name__ == "__main__":
    unittest.main()
