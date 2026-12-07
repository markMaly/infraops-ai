import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from scripts.m69_queue_monitor import collect


class AIBackendMetricsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "monitor.db"
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript("""
                CREATE TABLE resolver_cases(phase TEXT,started REAL,next_at REAL);
                CREATE TABLE resolver_heartbeat(worker TEXT,status TEXT,updated REAL,errors INTEGER);
                CREATE TABLE resolver_journal(ts REAL,phase TEXT,data TEXT);
            """)
            for stamp, backend, outcome in (
                (1000,"cloud","success"), (999,"cloud","TimeoutError"),
                (998,"local","circuit_open"), (997,"local","success"),
                (100,"local","success"), (99,"cloud","success"),
            ):
                db.execute("INSERT INTO resolver_journal VALUES (?,'ai_backend',?)",
                           (stamp,json.dumps({"backend":backend,"outcome":outcome,"model":"private-model"})))

    def test_recent_observations_and_redaction(self):
        before=self.path.read_bytes()
        ok,metrics=collect(self.path,now=1000)
        self.assertTrue(ok)
        for backend,outcome,count in (
            ("cloud","success",1),("cloud","failed",1),("cloud","circuit_open",0),
            ("local","success",2),("local","failed",0),("local","circuit_open",1),
        ):
            self.assertIn('infraops_soak_queue_ai_backend_recent_events{backend="'+backend+'",outcome="'+outcome+'"} '+str(count)+'\n',metrics)
        self.assertNotIn("private-model",metrics)
        self.assertNotIn("TimeoutError",metrics)
        self.assertEqual(self.path.read_bytes(),before)

    def test_no_recent_events_is_zero_observations(self):
        ok,metrics=collect(self.path,now=2000)
        self.assertTrue(ok)
        self.assertIn('infraops_soak_queue_ai_backend_observations{backend="local"} 0\n',metrics)
        self.assertIn('infraops_soak_queue_ai_backend_observations{backend="cloud"} 0\n',metrics)

    def test_missing_schema_is_not_zero_observations(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DROP TABLE resolver_journal")
        ok,metrics=collect(self.path,now=1000)
        self.assertTrue(ok)
        self.assertIn("infraops_soak_queue_ai_backend_schema_available 0\n",metrics)
        self.assertNotIn("infraops_soak_queue_ai_backend_observations{",metrics)

    def test_malformed_recent_event_fails_closed(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("INSERT INTO resolver_journal VALUES (1000,'ai_backend','invalid')")
        self.assertEqual(collect(self.path,now=1000),(False,"infraops_soak_queue_up 0\n"))
