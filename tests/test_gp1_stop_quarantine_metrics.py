import json
import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from scripts.m69_queue_monitor import collect


class StopQuarantineMetricsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "monitor.db"
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript("""
                CREATE TABLE resolver_cases(phase TEXT,started REAL,next_at REAL);
                CREATE TABLE resolver_heartbeat(worker TEXT,status TEXT,updated REAL,errors INTEGER);
                CREATE TABLE resolver_settings(id INTEGER PRIMARY KEY,data TEXT);
                CREATE TABLE recovery_reservations(created REAL,state TEXT);
                CREATE TABLE dns_recovery_reservation(created REAL,state TEXT);
                CREATE TABLE cross_site_coordination_claims(id TEXT);
                INSERT INTO recovery_reservations VALUES (100,'quarantined'),(200,'claimed'),(300,NULL);
                INSERT INTO dns_recovery_reservation VALUES (500,'uncertain');
                INSERT INTO cross_site_coordination_claims VALUES ('fixture');
            """)

    def test_strict_stop_observation(self):
        for raw, expected in ((None,None), ('broken',None),
                              (json.dumps({"emergency_stop":0}),None),
                              (json.dumps({"emergency_stop":False}),0),
                              (json.dumps({"emergency_stop":True}),1)):
            with self.subTest(raw=raw):
                with closing(sqlite3.connect(self.path)) as db, db:
                    db.execute("DELETE FROM resolver_settings")
                    if raw is not None:
                        db.execute("INSERT INTO resolver_settings VALUES (1,?)",(raw,))
                before = self.path.read_bytes()
                ok, metrics = collect(self.path,now=1000)
                self.assertTrue(ok)
                values = dict(row.rsplit(" ",1) for row in metrics.splitlines())
                self.assertEqual(values["infraops_soak_queue_agent_stop_observed"],str(int(expected is not None)))
                if expected is None:
                    self.assertNotIn("infraops_soak_queue_agent_stop_active",values)
                else:
                    self.assertEqual(values["infraops_soak_queue_agent_stop_active"],str(expected))
                self.assertEqual(self.path.read_bytes(),before)

    def test_quarantine_counts_and_unknown_schema(self):
        ok, metrics = collect(self.path,now=1000)
        self.assertTrue(ok)
        for kind,count in (("ordinary",2),("dns",1),("cross_site",1)):
            self.assertIn('infraops_soak_queue_quarantine_claims{kind="'+kind+'"} '+str(count)+'\n',metrics)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DROP TABLE cross_site_coordination_claims")
        ok, metrics = collect(self.path,now=1000)
        self.assertTrue(ok)
        self.assertIn('infraops_soak_queue_quarantine_schema_available{kind="cross_site"} 0',metrics)
        self.assertNotIn('infraops_soak_queue_quarantine_claims{kind="cross_site"}',metrics)
