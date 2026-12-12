import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from scripts.m69_queue_monitor import collect


class DatabaseMonitoringTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "resolver.db"
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript("""
                CREATE TABLE resolver_cases(phase TEXT,started REAL,next_at REAL);
                CREATE TABLE resolver_heartbeat(worker TEXT,status TEXT,updated REAL,errors INTEGER);
            """)

    def test_healthy_read_only_database(self):
        before = self.path.read_bytes()
        ok, metrics = collect(self.path, now=1000)
        self.assertTrue(ok)
        self.assertIn("infraops_soak_queue_database_integrity_ok 1\n", metrics)
        self.assertIn("infraops_soak_queue_database_locked 0\n", metrics)
        self.assertEqual(self.path.read_bytes(), before)

    def test_non_database_is_not_healthy(self):
        self.path.write_bytes(b"not a sqlite database" * 100)
        before = self.path.read_bytes()
        ok, metrics = collect(self.path, now=1000)
        self.assertFalse(ok)
        self.assertIn("infraops_soak_queue_database_integrity_ok 0\n", metrics)
        self.assertNotIn("database_integrity_ok 1", metrics)
        self.assertEqual(self.path.read_bytes(), before)

    def test_exclusive_lock_is_not_corruption(self):
        with closing(sqlite3.connect(self.path)) as db:
            db.execute("PRAGMA journal_mode=DELETE")
            db.execute("BEGIN EXCLUSIVE")
            try:
                ok, metrics = collect(self.path, now=1000)
                self.assertFalse(ok)
                self.assertIn("infraops_soak_queue_database_locked 1\n", metrics)
                self.assertNotIn("database_integrity_ok", metrics)
            finally:
                db.rollback()
        self.assertTrue(collect(self.path, now=1000)[0])
