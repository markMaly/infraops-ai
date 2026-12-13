from __future__ import annotations

import unittest

from resolver.application.use_cases.incident_correlation_facade import correlate_open_incidents
from resolver.application.use_cases.incident_explanations import explain_incidents


class IncidentCorrelationFacadeTests(unittest.TestCase):
    def test_groups_shared_fingerprint_without_parallel_engine(self):
        out = correlate_open_incidents(
            [
                {
                    "id": "inc-root",
                    "state": "open",
                    "fingerprint": "core-router-down",
                    "event": {"labels": {"alertname": "CoreRouterDown"}},
                },
                {
                    "id": "inc-symptom",
                    "state": "open",
                    "fingerprint": "core-router-down",
                    "event": {"labels": {"alertname": "HostUnreachable"}},
                },
            ]
        )
        self.assertTrue(out["ok"])
        self.assertFalse(out["parallel_correlator"])
        self.assertFalse(out["invented_data"])
        self.assertGreaterEqual(len(out["clusters"]), 1)
        cluster = out["clusters"][0]
        self.assertGreaterEqual(cluster["member_count"], 2)

    def test_explanations_include_correlation_block(self):
        out = explain_incidents(
            [
                {
                    "id": "a",
                    "state": "open",
                    "fingerprint": "wan",
                    "event": {"labels": {"alertname": "WANDown"}},
                },
                {
                    "id": "b",
                    "state": "open",
                    "fingerprint": "wan",
                    "event": {"labels": {"alertname": "DNSFail"}},
                },
            ]
        )
        self.assertTrue(out["ok"])
        self.assertIn("correlation", out)
        self.assertTrue(out["correlation"]["ok"])


if __name__ == "__main__":
    unittest.main()
