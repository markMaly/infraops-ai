"""UX-FIX-05: Grafana unavailable must never present zero alerts as healthy."""
from __future__ import annotations

import unittest
from unittest import mock

from resolver.application.use_cases.grafana_incident_center import (
    homepage_incident_brief,
    incident_center_snapshot,
)


def _health(status: str) -> dict:
    return {
        "status": status,
        "note_sk": "Nedostupný Grafana ≠ zdravá infraštruktúra.",
        "infra_implication": "unknown_not_healthy",
        "authority": "none",
        "invented_data": False,
    }


class GrafanaUnavailableHonestyTests(unittest.TestCase):
    def test_zero_active_with_grafana_down_is_not_healthy(self):
        for status in (
            "integration_unavailable",
            "unavailable",
            "auth_failed",
            "stale",
            "unknown",
            "degraded",
        ):
            with self.subTest(status=status):
                with mock.patch(
                    "resolver.grafana_incident_health.grafana_integration_health",
                    return_value=_health(status),
                ):
                    snap = incident_center_snapshot([])
                    brief = homepage_incident_brief([])
                self.assertIs(snap.get("grafana_unavailable_means_healthy"), False)
                self.assertIs(snap.get("zero_alerts_assumed"), False)
                self.assertFalse(snap["summary"]["counts_trusted"])
                self.assertIsNone(snap["summary"]["active"])
                self.assertNotEqual(brief["banner"]["tone"], "healthy")
                self.assertIn(brief["banner"]["tone"], ("warn", "unknown", "critical"))
                self.assertFalse(brief["alert_visibility"]["counts_trusted"])

    def test_trusted_zero_active_is_not_infra_all_clear(self):
        with mock.patch(
            "resolver.grafana_incident_health.grafana_integration_health",
            return_value={
                "status": "ok",
                "note_sk": "Viditeľnosť OK",
                "infra_implication": "visibility_ok_not_infra_proof",
                "infra_health_class": "Partial",
                "authority": "none",
                "invented_data": False,
            },
        ):
            snap = incident_center_snapshot([])
            brief = homepage_incident_brief([])
        self.assertTrue(snap["summary"]["counts_trusted"])
        self.assertEqual(snap["summary"]["active"], 0)
        # AUD-RC-11: zero Grafana alerts ≠ Healthy infrastructure banner.
        self.assertEqual(brief["banner"]["tone"], "partial")


if __name__ == "__main__":
    unittest.main()
