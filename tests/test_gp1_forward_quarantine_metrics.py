import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from scripts.m69_queue_monitor import collect


class ForwardQuarantineMetricsTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"monitor.db"
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript("""
                CREATE TABLE resolver_cases(phase TEXT,started REAL,next_at REAL);
                CREATE TABLE resolver_heartbeat(worker TEXT,status TEXT,updated REAL,errors INTEGER);
                CREATE TABLE recovery_sequences(id TEXT PRIMARY KEY,state TEXT,updated REAL);
                CREATE TABLE forward_step_tokens(sequence_id TEXT,step INTEGER,dispatch TEXT);
                CREATE TABLE recovery_sequence_steps(sequence_id TEXT,step INTEGER,dispatch TEXT,state TEXT);
                CREATE TABLE forward_reconciliation(sequence_id TEXT,disposition TEXT);
                INSERT INTO recovery_sequences VALUES ('fixture','blocked',900);
                INSERT INTO forward_step_tokens VALUES ('fixture',1,'dispatch');
            """)

    def change(self,sql):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(sql)

    def assert_quarantine(self,active):
        before=self.path.read_bytes()
        ok,metrics=collect(self.path,now=1000)
        self.assertTrue(ok)
        self.assertIn("infraops_soak_queue_forward_quarantine_evidence_available 1\n",metrics)
        self.assertIn("infraops_soak_queue_forward_quarantine_active "+str(int(active))+"\n",metrics)
        self.assertEqual(self.path.read_bytes(),before)

    def test_blocked_sequence_with_retained_token(self):
        self.assert_quarantine(True)
        self.change("INSERT INTO forward_reconciliation VALUES ('fixture','operator_released')")
        self.assert_quarantine(False)

    def test_degraded_sequence_requires_verified_step(self):
        self.change("UPDATE recovery_sequences SET state='degraded'")
        self.assert_quarantine(True)
        self.change("INSERT INTO recovery_sequence_steps VALUES ('fixture',1,'dispatch','verified')")
        self.assert_quarantine(False)

    def test_missing_ledger_does_not_report_inactive(self):
        self.change("DROP TABLE forward_reconciliation")
        ok,metrics=collect(self.path,now=1000)
        self.assertTrue(ok)
        self.assertIn("infraops_soak_queue_forward_quarantine_evidence_available 0\n",metrics)
        self.assertNotIn("infraops_soak_queue_forward_quarantine_active ",metrics)
