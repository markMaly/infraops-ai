import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from scripts.m69_queue_monitor import collect


class RecoveryOutcomeMetricsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "monitor.db"
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript("""
                CREATE TABLE resolver_cases(phase TEXT,started REAL,next_at REAL);
                CREATE TABLE resolver_heartbeat(worker TEXT,status TEXT,updated REAL,errors INTEGER);
                CREATE TABLE resolver_episodes(incident TEXT,generation INTEGER,fingerprint TEXT,started REAL,ended REAL,outcome TEXT,PRIMARY KEY(incident,generation));
                CREATE TABLE resolver_outcomes(incident TEXT,generation INTEGER,fingerprint TEXT,outcome TEXT,attempts INTEGER,operation TEXT,detail TEXT,created REAL,PRIMARY KEY(incident,generation,outcome));
            """)
            for ident, terminal, started, ended in (
                ("success","resolved",100,200),
                ("observed","resolved",200,300),
                ("failed","escalated",100,400),
                ("manual","escalated",200,400),
                ("replaced","superseded",300,400),
                ("unverified","resolved",400,500),
                ("active",None,600,None),
                ("mismatch","resolved",100,300),
                ("conflict","resolved",100,300),
            ):
                db.execute("INSERT INTO resolver_episodes VALUES (?,1,'fp',?,?,?)",(ident,started,ended,terminal))
            for ident, fp, outcome, attempts, operation in (
                ("success","fp","verified_repair",1,"private-operation"),
                ("observed","fp","observed_recovery",0,None),
                ("failed","fp","verified_repair",1,"private-operation"),
                ("failed","fp","escalated",1,"private-operation"),
                ("manual","fp","escalated",0,None),
                ("active","fp","verified_repair",1,"private-operation"),
                ("mismatch","wrong-fp","verified_repair",1,"private-operation"),
                ("conflict","fp","verified_repair",1,"private-operation"),
                ("conflict","fp","escalated",1,"private-operation"),
            ):
                db.execute("INSERT INTO resolver_outcomes VALUES (?,1,?,?,?,?, 'private-detail',700)",(ident,fp,outcome,attempts,operation))

    def test_terminal_classification_and_duration(self):
        before=self.path.read_bytes()
        ok,metrics=collect(self.path,now=1000)
        self.assertTrue(ok)
        for state,count in (("verified_repair",1),("observed_recovery",1),
                            ("escalated_after_attempt",1),("escalated_without_attempt",1),
                            ("superseded",1),("unverified_terminal",3)):
            self.assertIn('infraops_soak_queue_recovery_episodes{outcome="'+state+'"} '+str(count)+'\n',metrics)
        self.assertIn("infraops_soak_queue_verified_repair_duration_seconds_sum 100",metrics)
        self.assertIn("infraops_soak_queue_verified_repair_duration_seconds_count 1\n",metrics)
        self.assertNotIn("private-",metrics)
        self.assertEqual(self.path.read_bytes(),before)

    def test_missing_outcome_schema_is_unknown(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DROP TABLE resolver_outcomes")
        ok,metrics=collect(self.path,now=1000)
        self.assertTrue(ok)
        self.assertIn("infraops_soak_queue_recovery_outcome_schema_available 0\n",metrics)
        self.assertNotIn("infraops_soak_queue_recovery_episodes{",metrics)

    def test_invalid_verified_duration_rejected(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE resolver_episodes SET ended=50 WHERE incident='success'")
        self.assertEqual(collect(self.path,now=1000),(False,"infraops_soak_queue_up 0\n"))
