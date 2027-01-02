"""Bare HTTP 200 / HTML must never count as verified recovery."""
from __future__ import annotations

import json
import os
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest.mock import patch


class _HtmlHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        return

    def do_GET(self):
        body = b"<html>ok</html>"
        self.send_response(200)
        self.send_header("Content-Type", "text/html")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class _StructuredHandler(BaseHTTPRequestHandler):
    payload = {"healthy": True, "resource_id": "recovery-target:test"}

    def log_message(self, *args):
        return

    def do_GET(self):
        body = json.dumps(self.payload).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class IndependentVerifyFalsePositiveTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.addCleanup(self.tmp.cleanup)
        data = Path(self.tmp.name)
        self.html = ThreadingHTTPServer(("127.0.0.1", 0), _HtmlHandler)
        self.ok = ThreadingHTTPServer(("127.0.0.1", 0), _StructuredHandler)
        for srv in (self.html, self.ok):
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            self.addCleanup(srv.server_close)
            self.addCleanup(srv.shutdown)
        self.env = patch.dict(
            os.environ,
            {
                "INFRAOPS_STAGING": "1",
                "INFRAOPS_STAGING_DATA": str(data),
                "INFRAOPS_AGENT_STOP_DATABASE": str(data / "agent.sqlite"),
                "INFRAOPS_EXECUTOR_STOP_FILE": str(data / "stop"),
                "INFRAOPS_AGENT_DATABASE_UID": "0",
                "INFRAOPS_VERIFY_STABILIZE_SECONDS": "0",
                "INFRAOPS_STAGING_APP_PROBE": f"http://127.0.0.1:{self.html.server_address[1]}/",
            },
            clear=False,
        )
        self.env.start()
        self.addCleanup(self.env.stop)
        import importlib
        import staging.agent_entrypoint as agent

        importlib.reload(agent)
        self.agent = agent
        agent.ensure_layout()
        agent.init_database()

    def test_html_200_is_not_verified(self):
        evidence = self.agent._independent_verify(
            resource="service:staging-app",
            dispatch="a" * 64,
            generation=1,
        )
        self.assertEqual(evidence["outcome"], "failed")
        self.assertIsInstance(evidence["observed_state"], dict)
        self.assertEqual(evidence["observed_state"]["classification"], "unstructured_probe")

    def test_structured_healthy_passes(self):
        self.agent.APP_PROBE = f"http://127.0.0.1:{self.ok.server_address[1]}/"
        evidence = self.agent._independent_verify(
            resource="service:staging-app",
            dispatch="b" * 64,
            generation=1,
        )
        self.assertEqual(evidence["outcome"], "passed")
        self.assertIsInstance(evidence["observed_state"], dict)
        self.assertEqual(evidence["observed_state"]["classification"], "healthy")
        self.assertIs(evidence["observed_state"]["healthy"], True)

    def test_integer_healthy_rejected(self):
        _StructuredHandler.payload = {"healthy": 1}
        self.agent.APP_PROBE = f"http://127.0.0.1:{self.ok.server_address[1]}/"
        evidence = self.agent._independent_verify(
            resource="service:staging-app",
            dispatch="c" * 64,
            generation=1,
        )
        self.assertEqual(evidence["outcome"], "failed")
        self.assertIsInstance(evidence["observed_state"], dict)
        self.assertEqual(evidence["observed_state"]["classification"], "malformed_healthy")
        _StructuredHandler.payload = {"healthy": True, "resource_id": "recovery-target:test"}


if __name__ == "__main__":
    unittest.main()
