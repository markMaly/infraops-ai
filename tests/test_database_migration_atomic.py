"""Migration fault injection on the real resolver runtime and a temporary SQLite DB."""
import sqlite3
import unittest
from unittest.mock import patch
import test_upgrade_v232 as legacy

class AtomicMigrationTests(unittest.TestCase):
    def setUp(self):
        self.f=legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.env=self.f.env

    def test_failed_migration_rolls_back_ddl_and_case_backfill(self):
        self.f.event()
        with sqlite3.connect(self.f.db) as db:
            db.execute("DROP INDEX IF EXISTS resolver_cases_fingerprint_received")
            db.execute("DELETE FROM resolver_episodes")
            db.execute("UPDATE resolver_cases SET phase='resolved'")
        def fail(db):
            raise sqlite3.OperationalError("simulated migration failure")
        with patch.dict(self.env,{"resolver_jira_outbox_schema":fail}):
            with self.assertRaises(sqlite3.OperationalError):
                self.env["resolver_init"]()
        with sqlite3.connect(self.f.db) as db:
            self.assertIsNone(db.execute("SELECT 1 FROM sqlite_master WHERE name='resolver_cases_fingerprint_received'").fetchone())
            self.assertEqual(db.execute("SELECT COUNT(*) FROM resolver_episodes").fetchone()[0],0)
            self.assertEqual(db.execute("SELECT phase FROM resolver_cases").fetchone()[0],"resolved")
        self.env["resolver_init"]()
        self.env["resolver_init"]()
        with sqlite3.connect(self.f.db) as db:
            self.assertEqual(db.execute("SELECT outcome FROM resolver_episodes").fetchall(),[("resolved",)])
            self.assertEqual(db.execute("SELECT COUNT(*) FROM resolver_jira_outbox").fetchone()[0],1)
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchone()[0],"ok")
        self.f.rpc.assert_not_called()
