import sqlite3
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from resolver.independent_watchdog import watchdog_tick


class WatchdogObservationTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db = Path(tmp.name) / "watchdog.sqlite"
        self.cfg = {"mode": "full", "services": {
            "prometheus": "http://127.0.0.1:9090/-/ready"}}
        self.inspect = Mock(return_value=("a" * 64, "exited", False))
        self.probe = Mock(return_value="down")
        self.start = Mock()
        self.now = 1000

    def tick(self):
        result = watchdog_tick(
            self.db, self.cfg, self.inspect, self.probe, self.start,
            lambda: False, lambda: self.now, lambda _: None)
        self.now += 60
        return result[0]["status"]

    def test_unknown_observation_resets_confirmation(self):
        for observer in (self.inspect, self.probe):
            with self.subTest(observer=observer):
                self.assertEqual(self.tick(), "awaiting_confirmation")
                observer.side_effect = OSError("unavailable")
                self.assertEqual(self.tick(), "unknown")
                observer.side_effect = None
                with sqlite3.connect(self.db) as db:
                    self.assertEqual(db.execute(
                        "SELECT COUNT(*) FROM watchdog_state").fetchone(), (0,))
        self.assertEqual(self.tick(), "awaiting_confirmation")
        self.start.assert_not_called()

    def test_unknown_observation_does_not_remove_durable_claim(self):
        self.assertEqual(self.tick(), "awaiting_confirmation")
        self.inspect.side_effect = [
            ("a" * 64, "exited", False), OSError("preflight failed")]
        self.assertEqual(self.tick(), "unknown")
        self.inspect.side_effect = None
        self.assertEqual(self.tick(), "awaiting_confirmation")
        self.assertEqual(self.tick(), "quarantined_or_cooldown")
        with sqlite3.connect(self.db) as db:
            self.assertEqual(db.execute(
                "SELECT status FROM watchdog_attempts").fetchone(), ("claimed",))
        self.start.assert_not_called()
