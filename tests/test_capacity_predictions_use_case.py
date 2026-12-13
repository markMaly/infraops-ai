from __future__ import annotations

import unittest
from unittest import mock

from resolver.application.use_cases.capacity_predictions import capacity_predictions_report


class CapacityPredictionsUseCaseTests(unittest.TestCase):
    def test_disabled_never_invents(self):
        payload = capacity_predictions_report("/tmp/x.db", enabled=False)
        self.assertEqual(payload["forecasts"], [])
        self.assertFalse(payload["enabled"])
        self.assertTrue(payload["telemetry_gated"])

    def test_missing_database_empty(self):
        payload = capacity_predictions_report(None, enabled=True)
        self.assertEqual(payload["forecasts"], [])

    def test_normalizes_snapshot_rows(self):
        now = 1_700_000_000.0
        rows = [
            {
                "id": "qnap-volume1",
                "kind": "disk_used_percent",
                "observed": now - 60,
                "forecast": {"status": "projected_threshold"},
                "confidence": 0.71,
                "evidence": "trend",
                "source": "capacity_forecasts",
            }
        ]
        with mock.patch(
            "resolver.application.use_cases.capacity_predictions._load_capacity_snapshot",
            return_value=lambda database, now=None: rows,
        ):
            payload = capacity_predictions_report("db.sqlite", enabled=True, now=now)
        self.assertEqual(len(payload["forecasts"]), 1)
        self.assertEqual(payload["forecasts"][0]["title"], "qnap-volume1")
        self.assertEqual(payload["forecasts"][0]["confidence"], 0.71)
        self.assertEqual(payload["forecasts"][0]["metric_type"], "disk_used_percent")
        self.assertEqual(payload["forecasts"][0]["freshness"], "fresh")
        self.assertEqual(payload["forecasts"][0]["forecast_status"], "projected_threshold")


if __name__ == "__main__":
    unittest.main()
