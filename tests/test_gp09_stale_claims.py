import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from scripts.m69_queue_monitor import collect


class StaleClaimMonitoringTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "claims.db"
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript("""
                CREATE TABLE resolver_cases(phase TEXT,started REAL,next_at REAL);
                CREATE TABLE resolver_heartbeat(worker TEXT,status TEXT,updated REAL,errors INTEGER);
                CREATE TABLE poe_execution_claims(created REAL,state TEXT);
                CREATE TABLE port_execution_claims(created REAL,state TEXT);
                INSERT INTO poe_execution_claims VALUES
                    (100,'executing'),(700,'claimed'),(701,'claimed'),
                    (50,'verified'),(10,'blocked'),(200,NULL);
                INSERT INTO port_execution_claims VALUES (900,'uncertain');
            """)

    def test_stale_claims_are_reported_without_mutation(self):
        before = self.path.read_bytes()
        ok, metrics = collect(self.path, now=1000)
        self.assertTrue(ok)
        values = dict(row.rsplit(" ", 1) for row in metrics.splitlines())
        for name, kind, expected in (
            ("execution_claims_unresolved", "poe", 4),
            ("execution_claims_stale", "poe", 3),
            ("execution_claim_oldest_age_seconds", "poe", 900),
            ("execution_claims_unresolved", "port", 1),
            ("execution_claims_stale", "port", 0),
        ):
            key = 'infraops_soak_queue_' + name + '{kind="' + kind + '"}'
            self.assertEqual(float(values[key]), expected)
        self.assertEqual(self.path.read_bytes(), before)

    def test_missing_ledger_is_not_reported_as_empty(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DROP TABLE port_execution_claims")
        ok, metrics = collect(self.path, now=1000)
        self.assertTrue(ok)
        self.assertIn('infraops_soak_queue_execution_claim_schema_available{kind="port"} 0', metrics)
        self.assertNotIn('infraops_soak_queue_execution_claims_unresolved{kind="port"}', metrics)

    def test_invalid_claim_timestamp_fails_collection(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO poe_execution_claims VALUES (NULL,'executing')")
        self.assertEqual(collect(self.path, now=1000),
                         (False, "infraops_soak_queue_up 0\n"))
