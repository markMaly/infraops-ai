import sqlite3
import tempfile
from pathlib import Path
import unittest
from scripts import m69_queue_monitor as monitor

class QueueMonitorTests(unittest.TestCase):
    def test_queue_and_heartbeat(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as root:
            path=Path(root)/"test.db"
            with sqlite3.connect(path) as db:
                db.executescript("""
                CREATE TABLE resolver_cases(phase TEXT,started REAL,next_at REAL);
                CREATE TABLE resolver_heartbeat(worker TEXT,status TEXT,updated REAL,errors INTEGER);
                CREATE TABLE resolver_jira_outbox(incident TEXT,generation INTEGER,created REAL);
                CREATE TABLE jira_delivery(incident TEXT,generation INTEGER,state TEXT);
                INSERT INTO resolver_cases VALUES ('diagnosing',100,200),('awaiting_approval',100,100),('resolved',100,100);
                INSERT INTO resolver_heartbeat VALUES ('incident','ok',990,0),('ingestion','ok',100,0);
                INSERT INTO resolver_jira_outbox VALUES ('a',1,200),('b',1,300);
                INSERT INTO jira_delivery VALUES ('a',1,'uncertain');
                """)
            ok,metrics=monitor.collect(path,now=1000)
            self.assertTrue(ok)
            for line in ('infraops_soak_queue_due_incidents 1',
                         'infraops_soak_queue_oldest_due_seconds 800',
                         'infraops_soak_queue_heartbeat_fresh{worker="incident"} 1',
                         'infraops_soak_queue_heartbeat_fresh{worker="ingestion"} 0',
                         'infraops_soak_queue_heartbeat_observed{worker="jira"} 0',
                         'infraops_soak_queue_jira_pending 2',
                         'infraops_soak_queue_jira_delivery{state="uncertain"} 1'):
                key, expected = line.rsplit(" ", 1)
                parsed = dict(row.rsplit(" ", 1) for row in metrics.splitlines())
                self.assertIn(key, parsed)
                self.assertEqual(float(parsed[key]), float(expected))
    def test_missing_database_and_schema(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as root:
            path=Path(root)/"test.db"
            self.assertEqual(monitor.collect(path),(False,"infraops_soak_queue_up 0\n"))
            self.assertFalse(path.exists())
            with sqlite3.connect(path) as db:
                db.execute("CREATE TABLE unrelated(id INTEGER)")
            self.assertEqual(monitor.collect(path),(False,"infraops_soak_queue_up 0\n"))
