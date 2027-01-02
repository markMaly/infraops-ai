"""PR7-AUD-011: malformed transport responses are ambiguous, not confirmed zero."""
from __future__ import annotations

import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from staging.recovery_target_transport import AMBIGUOUS, CONFIRMED_APPLIED, RecoveryTargetTransport


class _Handler(BaseHTTPRequestHandler):
    mode = "applied"

    def log_message(self, *args):
        return

    def do_POST(self):
        length = int(self.headers.get("Content-Length") or "0")
        self.rfile.read(length)
        if _Handler.mode == "applied":
            body = {
                "status": "applied",
                "writes": 1,
                "mutation_count": 2,
                "mutation_result": "CONFIRMED_APPLIED",
                "resource_id": "recovery-target:staging-v1",
                "dispatch": "a" * 64,
            }
            raw = json.dumps(body).encode()
            self.send_response(200)
        elif _Handler.mode == "invalid_json":
            raw = b"{not-json"
            self.send_response(200)
        elif _Handler.mode == "server_error":
            raw = b"{}"
            self.send_response(500)
        else:
            raw = json.dumps({"status": "weird"}).encode()
            self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)


class TransportMutationContractTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.transport = RecoveryTargetTransport(base_url=f"http://127.0.0.1:{self.port}")

    def test_confirmed_apply(self):
        _Handler.mode = "applied"
        result = self.transport.mutate("start", "a" * 64)
        self.assertEqual(result["mutation_result"], CONFIRMED_APPLIED)
        self.assertEqual(result["writes"], 1)

    def test_invalid_json_is_unknown_or_ambiguous(self):
        _Handler.mode = "invalid_json"
        result = self.transport.mutate("start", "a" * 64)
        self.assertIn(result["mutation_result"], ("UNKNOWN", AMBIGUOUS))
        self.assertNotEqual(result["mutation_result"], "CONFIRMED_NOT_APPLIED")

    def test_http_500_is_ambiguous(self):
        _Handler.mode = "server_error"
        result = self.transport.mutate("start", "a" * 64)
        self.assertEqual(result["mutation_result"], AMBIGUOUS)


if __name__ == "__main__":
    unittest.main()
