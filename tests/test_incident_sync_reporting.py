import tempfile
import unittest
from unittest.mock import patch

from resolver import grafana_incident_health as health


class SyncReportingTests(unittest.TestCase):
    def test_failed_probe_is_never_processing_success(self):
        with tempfile.TemporaryDirectory() as inbox:
            for status in ("unavailable", "parse_error", "never_synced", "synced"):
                with self.subTest(status=status), patch.object(
                    health, "load_sync_health", return_value={"status": status, "observed": 100}
                ):
                    result = health.grafana_integration_health(
                        database="unused", inbox=inbox, now=120)
                    self.assertEqual(result["last_sync_age_seconds"], 20)
                    self.assertEqual(result["backlog"]["last_successful_processing_age_seconds"],
                                     20 if status == "synced" else None)
