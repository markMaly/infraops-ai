import json
import sqlite3
import tempfile
import unittest
from pathlib import Path

from resolver.wan_autonomous_healing import wan_autonomous_collect


class WanAutonomousPipelineTests(unittest.TestCase):
    def test_composes_starlink_and_teltonika_from_observations(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as root:
            db = Path(root) / "wan.sqlite"
            result = wan_autonomous_collect(
                db,
                {
                    "starlink_observation": {
                        "packet_loss": 0.1,
                        "outage": False,
                        "ethernet_ok": True,
                        "router_ok": True,
                        "reachability": True,
                    },
                    "starlink_actions": ["observe"],
                    "teltonika_enrollment": {
                        "device": "rutos1",
                        "model": "RUTX50",
                        "capabilities": ["reconnect_data", "read_status"],
                    },
                    "teltonika_observation": {
                        "data_session_failed": True,
                        "primary_wan_protected": True,
                    },
                },
                now=1000,
            )
            self.assertEqual(result["authority"], "none")
            self.assertFalse(result["automatic_write"])
            self.assertEqual(result["starlink"]["classification"], "temporary_satellite_degradation")
            self.assertEqual(result["teltonika"]["preferred_action"], "reconnect_data")
            self.assertFalse(result["replay_queued_physical_writes"])
            with sqlite3.connect(db) as conn:
                raw = conn.execute("SELECT result FROM wan_autonomous_latest").fetchone()[0]
            stored = json.loads(raw)
            self.assertEqual(stored["starlink"]["continuous_reboot"], False)
