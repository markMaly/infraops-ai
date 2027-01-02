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
        """Process E2E via real ``agent_main`` (Handler serve + startup), not import-safe.

        Full-runtime ``/health`` is ``{"status":"ok","version":"2.38.1"}`` (no stub
        ``package_native`` field). Docker production-container evidence is mandatory
        separately via ``scripts/v2381_prod_container_e2e.py``.
        """
        from hermetic_openai_secret import ensure_hermetic_openai_secret

        ensure_hermetic_openai_secret()
        port = _free_port()
        with tempfile.TemporaryDirectory(prefix="v2381-e2e-") as tmp:
            tmp_path = Path(tmp)
            db = (tmp_path / "agent.sqlite").resolve()
            _seed_db(db)
            runtime = Path(
                os.environ.get("INFRAOPS_V2381_RUNTIME_DIR")
                or (ROOT / "build" / "v2381-runtime")
            )
            env = os.environ.copy()
            env.update(
                {
                    "PYTHONPATH": str(ROOT),
                    "JARVIS_HTTP_BIND": "127.0.0.1",
                    "INFRAOPS_AGENT_HTTP_PORT": str(port),
                    "INFRAOPS_AGENT_STOP_DATABASE": str(db),
                    "INFRAOPS_AGENT_DATABASE": str(db),
                    "INFRAOPS_ALLOW_PHYSICAL_WRITES": "0",
                    "INFRAOPS_OPERATING_MODE": "shadow",
                    "INFRAOPS_AGENT_DATABASE_UID": str(os.getuid()),
                    "INFRAOPS_V2381_RUNTIME_DIR": str(runtime),
                    "OPENAI_MODEL": env.get("OPENAI_MODEL") or "gpt-test",
                }
            )
            proc = subprocess.Popen(
                [sys.executable, "-B", "-m", "resolver.bootstrap.agent_main"],
                cwd=str(ROOT),
                env=env,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
            )
            try:
                deadline = time.time() + 45
                body = None
                while time.time() < deadline:
                    try:
                        with urllib.request.urlopen(
                            f"http://127.0.0.1:{port}/health", timeout=1
                        ) as resp:
                            body = json.loads(resp.read().decode())
                            break
                    except Exception:
                        if proc.poll() is not None:
                            out = proc.stdout.read() if proc.stdout else ""
                            self.fail(f"agent_main exited early: {proc.returncode}\n{out}")
                        time.sleep(0.2)
                self.assertIsNotNone(body)
                self.assertEqual(body["status"], "ok")
                self.assertEqual(body["version"], "2.38.1")
                self.assertNotIn("package_native", body)
                try:
                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/ready", timeout=2
                    ) as resp:
                        ready = json.loads(resp.read().decode())
                except urllib.error.HTTPError as exc:
                    ready = json.loads(exc.read().decode())
                self.assertIn("ready", ready)
                self.assertEqual(ready.get("version"), "2.38.1")
                try:
                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/", timeout=3
                    ) as resp:
                        self.assertEqual(resp.status, 200)
                        html = resp.read().decode("utf-8", errors="replace")
                except urllib.error.HTTPError as exc:
                    html = exc.read().decode("utf-8", errors="replace")
                    self.fail(f"ui_root_http_{exc.code}")
                # FIX-108: functional markers — never response length alone.
                for marker in ("JARVIS", "data-theme=", "/manifest.webmanifest", "/ui-icon.svg"):
                    self.assertIn(marker, html)
                # Error-page detection: reject bare JSON/auth shells, not SPA source strings.
                self.assertTrue(html.lstrip().lower().startswith("<!doctype html>"))
                self.assertNotIn("Traceback (most recent call last)", html)
                self.assertNotEqual(html.strip(), '{"error":"Administrator authorization required"}')
                self.assertNotIn("<title>500", html)
                self.assertNotIn("<title>404", html)
                try:
                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/manifest.webmanifest", timeout=2
                    ) as resp:
                        self.assertEqual(resp.status, 200)
                        manifest = resp.read().decode("utf-8", errors="replace")
                except urllib.error.HTTPError as exc:
                    self.fail(f"manifest_http_{exc.code}")
                self.assertTrue(manifest.strip())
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
                try:
                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/metrics/workers", timeout=2
                    ) as resp:
                        mw_code = resp.status
                except urllib.error.HTTPError as exc:
                    mw_code = exc.code
                # Unauthenticated monitoring must not be 200 (FIX-107).
                self.assertNotEqual(mw_code, 200)
                self.assertNotIn(mw_code, (404,))  # endpoint must exist
                try:
                    with urllib.request.urlopen(
                        f"http://127.0.0.1:{port}/health/inventory", timeout=3
                    ) as resp:
                        inv_code = resp.status
                        inv = json.loads(resp.read().decode())
                except urllib.error.HTTPError as exc:
                    inv_code = exc.code
                    inv = json.loads(exc.read().decode())
                self.assertIn(inv_code, (200, 503))
                self.assertIn(inv.get("status"), ("ok", "degraded"))
                self.assertIn("sources", inv)
                self.assertIn("grafana", inv.get("sources") or {})
                with sqlite3.connect(str(db)) as conn:
                    tables = {
                        r[0]
                        for r in conn.execute(
                            "SELECT name FROM sqlite_master WHERE type='table'"
                        )
                    }
                    estop = conn.execute(
                        "SELECT value FROM settings WHERE key='emergency_stop'"
                    ).fetchone()
                    rows = conn.execute(
                        "SELECT data FROM resolver_settings WHERE id=1 LIMIT 2"
                    ).fetchall()
                self.assertIn("resolver_settings", tables)
                self.assertEqual(len(rows), 1)
                settings = json.loads(rows[0][0])
                # FIX-109: missing E-Stop must never count as success.
                self.assertIs(settings.get("emergency_stop"), True)
                self.assertEqual(estop[0], "1")
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=8)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)
                if proc.stdout:
                    proc.stdout.close()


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
                # Sock exists after bind() before listen(); wait until connect works.
                deadline = time.time() + 10
                ready = False
                while time.time() < deadline:
                    if proc.poll() is not None:
                        out = proc.stdout.read() if proc.stdout else ""
                        self.fail(f"executor exited early: {proc.returncode}\n{out}")
                    if Path(sock_path).exists():
                        probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                        try:
                            probe.connect(sock_path)
                            ready = True
                            break
                        except (ConnectionRefusedError, FileNotFoundError):
                            time.sleep(0.05)
                        finally:
                            probe.close()
                    else:
                        time.sleep(0.05)
                self.assertTrue(ready, "propose.sock not accepting")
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
                if proc.stdout:
                    proc.stdout.close()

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
                # Sock path exists after bind() but before listen(); retry connect
                # through ACL setup to avoid ConnectionRefusedError flakes.
                deadline = time.time() + 10
                resp = None
                last_err: Exception | None = None
                while time.time() < deadline:
                    if proc2.poll() is not None:
                        out = proc2.stdout.read() if proc2.stdout else ""
                        self.fail(f"executor2 exited early: {proc2.returncode}\n{out}")
                    if not Path(sock_path2).exists():
                        time.sleep(0.05)
                        continue
                    client = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    try:
                        client.connect(sock_path2)
                        client.sendall(b'{"_ui":"list"}\n')
                        raw = client.makefile("rb").readline(65536)
                        resp = json.loads(raw.decode())
                        break
                    except (ConnectionRefusedError, FileNotFoundError, ConnectionResetError) as exc:
                        last_err = exc
                        time.sleep(0.05)
                    finally:
                        client.close()
                if resp is None:
                    self.fail(
                        f"executor2 sock not accepting before deadline: {last_err!r}"
                    )
                self.assertEqual(resp.get("error"), "peer_unauthorized")
                # A client that connects and then sends must still read the denial.
                # Closing the socket before that write is a broken pipe, not a rejection.
                delayed = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                try:
                    delayed.connect(sock_path2)
                    time.sleep(0.05)
                    delayed.sendall(b'{"_ui":"list"}\n')
                    reader = delayed.makefile("rb")
                    try:
                        delayed_raw = reader.readline(65536)
                    finally:
                        reader.close()
                finally:
                    delayed.close()
                self.assertEqual(json.loads(delayed_raw.decode()), {"error": "peer_unauthorized"})
            finally:
                proc2.terminate()
                try:
                    proc2.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc2.kill()
                if proc2.stdout:
                    proc2.stdout.close()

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
                # Import-safe smoke only — production HTTP E2E is mandatory via
                # scripts/v2381_prod_container_e2e.py (CI INFRAOPS_REQUIRE_…).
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
                evidence["image_import_safe_smoke"] = {
                    "returncode": run.returncode,
                    "stdout": run.stdout[-1000:],
                    "stderr": run.stderr[-1000:],
                    "satisfies_prod_container_e2e": False,
                }
                self.assertEqual(run.returncode, 0, run.stdout + run.stderr)
                if (os.environ.get("INFRAOPS_REQUIRE_V2381_PROD_CONTAINER_E2E") or "").strip() in (
                    "1",
                    "true",
                    "TRUE",
                ):
                    prod_ev = ROOT / "docs" / "v2381" / "evidence" / "v2381-prod-container-e2e-evidence.json"
                    self.assertTrue(
                        prod_ev.is_file(),
                        "mandatory prod-container E2E evidence missing — "
                        "run scripts/v2381_prod_container_e2e.py",
                    )
                    payload = json.loads(prod_ev.read_text(encoding="utf-8"))
                    self.assertTrue(payload.get("real_agent_main"))
                    self.assertTrue(payload.get("real_http_server"))
                    self.assertFalse(payload.get("import_safe_only"))
            else:
                if (os.environ.get("INFRAOPS_REQUIRE_V2381_PROD_CONTAINER_E2E") or "").strip() in (
                    "1",
                    "true",
                    "TRUE",
                ):
                    self.fail("docker unavailable but INFRAOPS_REQUIRE_V2381_PROD_CONTAINER_E2E=1")
                self.skipTest("docker unavailable in this environment — CI must build image")

            # Always write local evidence artifact path for operators.
            out = Path(os.environ.get("V2381_E2E_EVIDENCE") or (tmp_path := Path(tmp)) / "evidence.json")
            out.write_text(json.dumps(evidence, indent=2) + "\n", encoding="utf-8")


class V2381DispatchIntegration(unittest.TestCase):
    def test_package_dispatch_without_env_module(self):
        from hermetic_openai_secret import ensure_hermetic_openai_secret

        ensure_hermetic_openai_secret()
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
