"""Phase VIII production readiness beyond /health."""
from __future__ import annotations

import json
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch

from scripts import production_readiness as ready


class _HealthHandler(BaseHTTPRequestHandler):
    payload = {"status": "ok", "version": "2.36"}

    def log_message(self, *args):
        return

    def do_GET(self):
        body = json.dumps(self.payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class ProductionReadinessTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _HealthHandler)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.shutdown)
        self.base = f"http://127.0.0.1:{self.server.server_address[1]}"

    def test_health_only_go(self):
        report = ready.evaluate(health_url=self.base + "/health", expected_version="2.36")
        self.assertTrue(report["liveness"])
        self.assertEqual(report["decision"], "GO")
        self.assertFalse(report["physical_writes_authorized"])

    def test_version_mismatch_no_go(self):
        report = ready.evaluate(health_url=self.base + "/health", expected_version="2.35")
        self.assertEqual(report["decision"], "NO_GO")
        self.assertIn("version", report["failed"])

    def test_pending_marker_blocks(self):
        with tempfile.TemporaryDirectory() as folder:
            state = Path(folder) / "state.json"
            state.write_text(json.dumps({"commit": "a" * 40, "version": "2.36"}), encoding="utf-8")
            Path(str(state) + ".pending").write_text("{}", encoding="utf-8")
            report = ready.evaluate(
                health_url=self.base + "/health",
                expected_version="2.36",
                expected_commit="a" * 40,
                state_path=str(state),
            )
        self.assertEqual(report["decision"], "NO_GO")
        self.assertIn("pending_marker", report["failed"])


if __name__ == "__main__":
    unittest.main()
