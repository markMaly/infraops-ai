from __future__ import annotations

import unittest

from resolver.application.use_cases.incident_explanations import (
    explain_incident,
    explain_incidents,
)


class IncidentExplanationTests(unittest.TestCase):
    def test_missing_incident(self):
        out = explain_incident(None)
        self.assertFalse(out["ok"])
        self.assertFalse(out["invented_data"])
        self.assertEqual(out["authority"], "none")

    def test_explains_observed_fields(self):
        incident = {
            "id": "inc-1",
            "state": "open",
            "event": {"labels": {"alertname": "WANLatencyHigh", "severity": "critical", "jira": "OPS-42"}},
            "resolver": {"phase": "resolving", "detail": "Planning multi-WAN fail-over verification."},
            "root_cause_candidates": [{"id": "starlink", "score": 0.62}],
            "recurrence": {"occurrences": 2},
        }
        out = explain_incident(incident)
        self.assertTrue(out["ok"])
        kinds = {c["kind"] for c in out["claims"]}
        self.assertIn("confirmed", kinds)
        self.assertIn("hypothesis", kinds)
        self.assertIn("WANLatencyHigh", out["summary"])
        self.assertTrue(out["requires_independent_verification"])

    def test_batch_unavailable(self):
        out = explain_incidents(None)
        self.assertFalse(out["ok"])
        self.assertEqual(out["explanations"], [])


if __name__ == "__main__":
    unittest.main()
