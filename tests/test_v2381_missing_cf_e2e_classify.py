"""Harness classification for missing-CF production-container E2E probes."""
from __future__ import annotations

import unittest

from scripts.v2381_prod_container_e2e import (
    classify_http_probe_result,
    evaluate_missing_cf_fail_closed,
)


class MissingCfProbeClassificationTests(unittest.TestCase):
    def test_empty_paths_are_transport_not_left_open(self):
        """Regression: empty probe used to default missing keys to HTTP 200."""
        result = evaluate_missing_cf_fail_closed({})
        self.assertFalse(result["ok"])
        self.assertEqual(result["verdict"], "transport_or_startup_failure")
        self.assertEqual(result["error"], "missing_cf_config_transport_or_startup")
        self.assertNotEqual(result["error"], "missing_cf_config_left_protected_open")

    def test_protected_200_is_auth_regression(self):
        paths = {
            "/metrics/workers": {"status": 200, "body_prefix": "open"},
            "/v1/monitoring": {"status": 200, "body_prefix": "open"},
            "/health": {"status": 200, "body_prefix": "{}"},
            "/ready": {"status": 401, "body_prefix": '{"error":"cloudflare_access_misconfigured"}'},
            "/": {"status": 401, "body_prefix": '{"error":"cloudflare_access_misconfigured"}'},
            "/auth/session": {"status": 401, "body_prefix": '{"error":"cloudflare_access_misconfigured"}'},
        }
        result = evaluate_missing_cf_fail_closed(paths)
        self.assertFalse(result["ok"])
        self.assertEqual(result["verdict"], "left_open")
        self.assertEqual(result["error"], "missing_cf_config_left_protected_open")

    def test_protected_401_is_fail_closed(self):
        paths = {
            "/metrics/workers": {
                "status": 401,
                "body_prefix": '{"error":"cloudflare_access_misconfigured"}',
            },
            "/v1/monitoring": {
                "status": 401,
                "body_prefix": '{"error":"cloudflare_access_misconfigured"}',
            },
            "/health": {"status": 200, "body_prefix": '{"status":"ok"}'},
            "/ready": {"status": 401, "body_prefix": '{"error":"cloudflare_access_misconfigured"}'},
            "/": {"status": 401, "body_prefix": '{"error":"cloudflare_access_misconfigured"}'},
            "/auth/session": {
                "status": 401,
                "body_prefix": '{"error":"cloudflare_access_misconfigured"}',
            },
        }
        result = evaluate_missing_cf_fail_closed(paths)
        self.assertTrue(result["ok"])
        self.assertEqual(result["verdict"], "fail_closed")
        self.assertIsNone(result["error"])
        self.assertIn("cloudflare_access_misconfigured", result["paths"]["/metrics/workers"]["body_prefix"])

    def test_transport_error_classified(self):
        self.assertEqual(
            classify_http_probe_result({"status": None, "transport_error": "URLError"}),
            "transport_failure",
        )
        self.assertEqual(classify_http_probe_result({"status": 401}), "auth_denied")
        self.assertEqual(classify_http_probe_result({"status": 200}), "open")


if __name__ == "__main__":
    unittest.main()
