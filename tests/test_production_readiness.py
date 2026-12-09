"""Phase X production readiness beyond /health — NOT_CONFIGURED must not GO."""
from __future__ import annotations

import json
import sqlite3
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from scripts import production_readiness as ready


class _Handler(BaseHTTPRequestHandler):
    health = {"status": "ok", "version": "2.37"}
    ready_payload = {"ready": True, "unified_stop_active": False}

    def log_message(self, *args):
        return

    def do_GET(self):
        if self.path.startswith("/ready"):
            body = json.dumps(self.ready_payload).encode()
            code = 200 if self.ready_payload.get("ready") is True else 503
        else:
            body = json.dumps(self.health).encode()
            code = 200
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class ProductionReadinessTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def _db(self, folder):
        path = Path(folder) / "history.db"
        with sqlite3.connect(path) as db:
            db.execute(
                "CREATE TABLE recovery_execution_claims(dispatch TEXT PRIMARY KEY, incident TEXT, generation INTEGER, target TEXT, fence_token INTEGER, executor_id TEXT, operation TEXT, before_state TEXT, policy_version TEXT, state TEXT, observed REAL)"
            )
            db.execute(
                "CREATE TABLE recovery_execution_journal(seq INTEGER PRIMARY KEY, dispatch TEXT, state TEXT, observed REAL, detail TEXT)"
            )
            db.execute("CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY, data TEXT)")
            db.execute(
                "INSERT INTO resolver_settings VALUES (1,?)",
                (json.dumps({"emergency_stop": False}),),
            )
        return path

    def test_health_only_is_no_go_for_production(self):
        report = ready.evaluate(health_url=self.base + "/health", expected_version="2.37")
        self.assertTrue(report["liveness"])
        self.assertEqual(report["decision"], "NO_GO")
        self.assertIn("ready_endpoint", report["failed"])
        self.assertIn("database", report["failed"])

    def test_version_mismatch_no_go(self):
        report = ready.evaluate(health_url=self.base + "/health", expected_version="2.35")
        self.assertEqual(report["decision"], "NO_GO")
        self.assertIn("version", report["failed"])

    def test_pending_marker_blocks(self):
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder) / "state.json"
            state.write_text(json.dumps({"commit": "a" * 40, "version": "2.37"}), encoding="utf-8")
            Path(str(state) + ".pending").write_text("{}", encoding="utf-8")
            db = self._db(folder)
            report = ready.evaluate(
                health_url=self.base + "/health",
                ready_url=self.base + "/ready",
                expected_version="2.37",
                expected_commit="a" * 40,
                state_path=str(state),
                database=str(db),
            )
        self.assertEqual(report["decision"], "NO_GO")
        self.assertIn("pending_marker", report["failed"])

    def test_full_production_scope_go(self):
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder) / "state.json"
            state.write_text(json.dumps({"commit": "a" * 40, "version": "2.37"}), encoding="utf-8")
            db = self._db(folder)
            report = ready.evaluate(
                health_url=self.base + "/health",
                ready_url=self.base + "/ready",
                expected_version="2.37",
                expected_commit="a" * 40,
                state_path=str(state),
                database=str(db),
                scope="production",
            )
        self.assertEqual(report["decision"], "GO")
        self.assertFalse(report["physical_writes_authorized"])

    def test_unknown_stop_blocks(self):
        _Handler.ready_payload = {"ready": True, "unified_stop_active": "maybe"}
        self.addCleanup(lambda: setattr(_Handler, "ready_payload", {"ready": True, "unified_stop_active": False}))
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder) / "state.json"
            state.write_text(json.dumps({"commit": "a" * 40}), encoding="utf-8")
            db = self._db(folder)
            report = ready.evaluate(
                health_url=self.base + "/health",
                ready_url=self.base + "/ready",
                expected_version="2.37",
                expected_commit="a" * 40,
                state_path=str(state),
                database=str(db),
            )
        self.assertEqual(report["decision"], "NO_GO")
        self.assertIn("emergency_stop_clear", report["failed"])


if __name__ == "__main__":
    unittest.main()
