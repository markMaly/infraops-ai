"""INT-001 integration through bootstrap, REST dispatch and durable SQLite."""
import tempfile
import unittest
from pathlib import Path

from resolver.bootstrap.twin_wiring import build_digital_twin_platform
from resolver.presentation.api.digital_twin import digital_twin_http_dispatch


class TwinMemoryPairTests(unittest.TestCase):
    def setUp(self):
        directory = self.enterContext(tempfile.TemporaryDirectory())
        self.db = Path(directory) / "memory.sqlite"
        self.db.touch(mode=0o600)

    def platform(self):
        return build_digital_twin_platform(
            memory_database=str(self.db),
            enrolled_dependencies={"technitium_dns": ["mikrotik_ccr2004"]},
        )

    def request(self, platform, **kwargs):
        return digital_twin_http_dispatch(
            "/api/digital-twin/predictive", method="POST",
            body={"surface": "live_twin_recurrence_prediction", "fingerprint": "dns",
                  "origin_assets": ["mikrotik_ccr2004"]},
            platform_factory=lambda: platform, authorized=True, **kwargs,
        )

    def test_recurrence_survives_restart_without_duplicate_evidence(self):
        platform = self.platform()
        self.assertEqual(self.request(platform)[1]["status"], "unavailable")
        for i in (1, 1, 2):
            platform.predictive.intelligence.remember_incident(
                incident_id=f"inc-{i}", fingerprint="dns", status="open",
                evidence_ids=(f"probe-{i}",), now=100.0 * i,
            )
        status, response = self.request(self.platform())
        self.assertEqual(status, 200)
        self.assertTrue(response["ok"], response)
        self.assertEqual(response["forecast"]["occurrence_count"], 2)
        self.assertEqual(response["forecast"]["median_interval_seconds"], 100)
        self.assertIsNotNone(response["forecast"]["twin_impact"])
        self.assertEqual(len(set(response["evidence_ids"])), 2)
        self.assertFalse(response["physical_writes"])
        self.assertEqual(response["authority"], "none")

    def test_missing_memory_and_explicit_disable(self):
        for platform in (build_digital_twin_platform(memory_database=""), self.platform()):
            status, response = self.request(platform, memory_factory=lambda: None)
            self.assertEqual(status, 200)
            self.assertEqual(response["status"], "unavailable")
            self.assertFalse(response["ok"])

    def test_persisted_correlation_requires_twin_overlap(self):
        service = self.platform().predictive.intelligence
        for key in ("mikrotik_ccr2004", "missing-router"):
            service.record_correlation(
                left_key=key, right_key="incident-1", relation="co_occur",
                support_count=2, evidence_ids=("event-1", "event-2"),
                confidence=0.7, first_seen_at=1.0, last_seen_at=2.0,
            )
        adapter = self.platform().predictive
        known = adapter.historical_incident_correlation("mikrotik_ccr2004")
        self.assertEqual(known.status, "available")
        self.assertIn("event-1", known.evidence_ids)
        self.assertEqual(adapter.historical_incident_correlation("missing-router").status, "unavailable")

    def test_no_memory_database_does_not_create_forecasts(self):
        platform = build_digital_twin_platform(memory_database="")
        self.assertIsNone(platform.predictive.memory)
        status, response = self.request(platform)
        self.assertEqual(status, 200)
        self.assertEqual(response["status"], "unavailable")
        self.assertIsNone(response.get("forecast"))
