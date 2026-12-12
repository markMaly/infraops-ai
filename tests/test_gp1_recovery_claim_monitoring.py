import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from scripts.m69_queue_monitor import collect


class RecoveryClaimMonitoringTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "claims.db"
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript("""
                CREATE TABLE resolver_cases(phase TEXT,started REAL,next_at REAL);
                CREATE TABLE resolver_heartbeat(worker TEXT,status TEXT,updated REAL,errors INTEGER);
                CREATE TABLE dns_recovery_reservation(created REAL,state TEXT);
                CREATE TABLE recovery_reservations(created REAL,state TEXT);
                CREATE TABLE recovery_multi_gate(created REAL);
                CREATE TABLE recovery_sequences(updated REAL,state TEXT);
                INSERT INTO dns_recovery_reservation VALUES (500,'uncertain');
                INSERT INTO recovery_reservations VALUES (100,'quarantined'),(900,'claimed');
                INSERT INTO recovery_multi_gate VALUES (700);
                INSERT INTO recovery_sequences VALUES
                    (100,'claimed'),(800,NULL),(10,'completed'),(10,'blocked'),(10,'degraded');
            """)

    def test_expanded_claim_metrics_are_read_only(self):
        before = self.path.read_bytes()
        ok, metrics = collect(self.path, now=1000)
        self.assertTrue(ok)
        values = dict(row.rsplit(" ", 1) for row in metrics.splitlines())
        for kind, count, stale, oldest in (
            ("dns", 1, 1, 500), ("ordinary", 2, 1, 900),
            ("multi", 1, 1, 300), ("forward", 2, 1, 900),
        ):
            for metric, expected in (
                ("execution_claim_schema_available", 1),
                ("execution_claims_unresolved", count),
                ("execution_claims_stale", stale),
                ("execution_claim_oldest_age_seconds", oldest),
            ):
                key = 'infraops_soak_queue_' + metric + '{kind="' + kind + '"}'
                self.assertEqual(float(values[key]), expected)
        self.assertEqual(self.path.read_bytes(), before)

    def test_missing_dns_schema_is_not_healthy_zero(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DROP TABLE dns_recovery_reservation")
        ok, metrics = collect(self.path, now=1000)
        self.assertTrue(ok)
        self.assertIn('infraops_soak_queue_execution_claim_schema_available{kind="dns"} 0', metrics)
        self.assertNotIn('infraops_soak_queue_execution_claims_unresolved{kind="dns"}', metrics)

    def test_bad_forward_timestamp_fails_collection(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO recovery_sequences VALUES (NULL,'claimed')")
        self.assertEqual(collect(self.path, now=1000),
                         (False, "infraops_soak_queue_up 0\n"))
