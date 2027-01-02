import json
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from resolver.enrolled_service_health import observe_enrolled_service, validate_enrollment


class _Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        return

    def do_GET(self):
        body = json.dumps({"status": "ok", "bridge": "homebridge"}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


class EnrolledServiceHealthTests(unittest.TestCase):
    def setUp(self):
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.port = self.server.server_address[1]
        threading.Thread(target=self.server.serve_forever, daemon=True).start()
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)

    def test_observe_homebridge_contract(self):
        entry = {
            "service_id": "homebridge.lab",
            "host": "127.0.0.1",
            "health_url": f"http://127.0.0.1:{self.port}/",
            "service_type": "homebridge",
            "expected_json_fields": {"status": "ok"},
            "verify_tls": False,
            "recovery": "systemd",
        }
        spec = validate_enrollment(entry)
        self.assertEqual(spec["service_type"], "homebridge")
        obs = observe_enrolled_service(entry)
        self.assertTrue(obs["ok"])
        self.assertEqual(obs["source"], "enrolled_service_health")

    def test_rejects_invented_mutation_method(self):
        with self.assertRaises(ValueError):
            validate_enrollment(
                {
                    "service_id": "x",
                    "host": "127.0.0.1",
                    "health_url": "http://127.0.0.1/",
                    "method": "POST",
                }
            )

    def test_https_requires_tls_verification(self):
        with self.assertRaises(ValueError) as ctx:
            validate_enrollment(
                {
                    "service_id": "secure.lab",
                    "host": "example.test",
                    "health_url": "https://example.test/health",
                    "verify_tls": False,
                }
            )
        self.assertEqual(str(ctx.exception), "tls_verification_required")


if __name__ == "__main__":
    unittest.main()
