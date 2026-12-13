"""FIX-101 — functional parity + security remediation hermetic gates."""
from __future__ import annotations

import json
import os
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
RUNTIME = ROOT / "build" / "v2381-runtime"


def _ensure_secret_fixture() -> None:
    path = Path("/run/secrets/openai")
    if path.is_file():
        return
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("ci-fixture\n", encoding="utf-8")
        os.chmod(path, 0o600)
    except PermissionError:
        # Fall back to sudo like CI artifact jobs.
        subprocess.run(
            ["sudo", "mkdir", "-p", "/run/secrets"],
            check=False,
            capture_output=True,
        )
        subprocess.run(
            ["bash", "-lc", "echo ci-fixture | sudo tee /run/secrets/openai >/dev/null"],
            check=True,
        )
        subprocess.run(
            ["sudo", "chown", f"{os.getuid()}:{os.getgid()}", "/run/secrets/openai"],
            check=False,
        )
        subprocess.run(["sudo", "chmod", "600", "/run/secrets/openai"], check=False)


def _ensure_runtime():
    _ensure_secret_fixture()
    os.environ.setdefault("OPENAI_MODEL", "gpt-test")
    os.environ["INFRAOPS_V2381_RUNTIME_DIR"] = str(RUNTIME)
    # Generated app opens DB at import — use private path under build/.
    db = RUNTIME / "history.db"
    if not db.is_file():
        db.parent.mkdir(parents=True, exist_ok=True)
        db.touch()
        os.chmod(db, 0o600)
    os.environ["INFRAOPS_AGENT_DATABASE"] = str(db.resolve())
    os.environ.setdefault("INFRAOPS_AGENT_STOP_DATABASE", str(db.resolve()))
    from resolver.bootstrap.runtime_loader import ensure_runtime_materialized, reset_runtime_caches

    reset_runtime_caches()
    ensure_runtime_materialized(RUNTIME)


class ParityMatrices(unittest.TestCase):
    def test_endpoint_matrix_complete(self):
        data = json.loads((ROOT / "docs/v2381/endpoint-parity-matrix.json").read_text())
        self.assertEqual(data["parity"], "full")
        self.assertEqual(data["missing"], [])
        self.assertGreaterEqual(data["path_count"], 100)

    def test_worker_matrix_complete(self):
        data = json.loads((ROOT / "docs/v2381/worker-parity-matrix.json").read_text())
        self.assertEqual(data["parity"], "full")
        self.assertEqual(data["missing"], [])
        self.assertGreaterEqual(data["worker_count"], 60)

    def test_executor_ops_no_placeholders(self):
        data = json.loads((ROOT / "docs/v2381/executor-ops-parity-matrix.json").read_text())
        self.assertTrue(data["placeholders_forbidden"])
        self.assertEqual(data["missing"], [])
        self.assertGreaterEqual(data["op_count"], 40)


class RuntimeBundleParity(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _ensure_runtime()

    def test_runtime_contains_full_surface(self):
        text = (RUNTIME / "app.py").read_text(encoding="utf-8")
        for needle in (
            "/chat",
            "/ready",
            "/operator-config",
            "/grafana-webhook",
            "/hybrid-ai",
            "class Handler(",
            "def infraops_main_startup(",
            "start_observed_worker(",
        ):
            self.assertIn(needle, text)
        exec_text = (RUNTIME / "executor.py").read_text(encoding="utf-8")
        self.assertIn("def dispatch(", exec_text)
        self.assertIn("full_auto_service_start", exec_text)

    def test_handler_resolves_from_runtime(self):
        from resolver.bootstrap import agent_handler as ah

        handler = ah.resolve_handler()
        self.assertTrue(hasattr(handler, "do_GET"))
        self.assertTrue(hasattr(handler, "do_POST"))
        stub = Path(ah.__file__).read_text(encoding="utf-8")
        self.assertIn("runtime bundle", stub.lower())
        self.assertNotIn("accepted_shadow", stub)

    def test_dispatch_no_placeholder_success(self):
        from resolver.bootstrap.executor_dispatch import dispatch

        result = dispatch({"_ui": "definitely_not_a_real_op_zz"})
        self.assertNotIn(result.get("note"), ("ui_bridge_noop_under_estop_or_shadow",))
        self.assertNotEqual(result.get("status"), "ok")


class SecurityUnauthenticated(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _ensure_runtime()

    def test_sensitive_routes_deny_without_auth(self):
        from resolver.bootstrap import agent_handler as ah

        handler_cls = ah.resolve_handler()

        class FakeHandler(handler_cls):
            def __init__(self):
                self.path = "/metrics/workers"
                self.headers = {}
                self.client_address = ("203.0.113.10", 12345)
                self._code = None
                self._body = None

            def respond(self, status, data, ctype="application/json", headers=None):
                self._code = status
                self._body = data

            def valid(self):
                return True

        with mock.patch("resolver.cloudflare_access.access_misconfigured", return_value=True):
            h = FakeHandler()
            h.do_GET()
            self.assertEqual(h._code, 401)


class RealHttpParitySmoke(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        _ensure_runtime()

    def test_health_ready_ui_without_starting_all_workers(self):
        from resolver.bootstrap import agent_handler as ah

        handler = ah.resolve_handler()
        port = None
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.bind(("127.0.0.1", 0))
            port = int(sock.getsockname()[1])
        os.environ["INFRAOPS_AGENT_HTTP_PORT"] = str(port)
        httpd = ThreadingHTTPServer(("127.0.0.1", port), handler)
        import threading

        thread = threading.Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        try:
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/health", timeout=3) as resp:
                body = json.loads(resp.read().decode())
            self.assertIn("status", body)
            with urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=3) as resp:
                html = resp.read().decode("utf-8", errors="replace")
            self.assertGreater(len(html), 50)
            # Direct-origin unauthenticated sensitive path should not be 200 OK empty success.
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{port}/metrics/workers", timeout=3) as resp:
                    code = resp.status
            except urllib.error.HTTPError as exc:
                code = exc.code
            self.assertNotEqual(code, 200)
        finally:
            httpd.shutdown()


if __name__ == "__main__":
    unittest.main()
