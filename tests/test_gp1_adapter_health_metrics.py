import sqlite3
import tempfile
import unittest
from contextlib import closing
from pathlib import Path

from scripts.m69_queue_monitor import collect


class AdapterHealthMetricsTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "monitor.db"
        with closing(sqlite3.connect(self.path)) as db, db:
            db.executescript("""
                CREATE TABLE resolver_cases(phase TEXT,started REAL,next_at REAL);
                CREATE TABLE resolver_heartbeat(worker TEXT,status TEXT,updated REAL,errors INTEGER);
                CREATE TABLE integration_credentials(integration TEXT,device TEXT,ciphertext BLOB,PRIMARY KEY(integration,device));
                CREATE TABLE integration_check_status(integration TEXT,device TEXT,status TEXT,checked_at REAL,PRIMARY KEY(integration,device));
            """)
            for i, status, stamp in (
                (0,"ok",1900), (1,"failed",1900), (2,"ok",100),
                (3,"not_enrolled",1900), (4,"not_configured",1900),
                (5,"ok",2010), (6,"private-status",1900), (7,None,None),
                (8,"ok",None), (9,"ok",1100),
            ):
                device="private-device-"+str(i)
                db.execute("INSERT INTO integration_credentials VALUES (?,?,?)",("fixture",device,b"private-ciphertext"))
                if i != 7:
                    db.execute("INSERT INTO integration_check_status VALUES (?,?,?,?)",("fixture",device,status,stamp))
            db.execute("INSERT INTO integration_check_status VALUES ('fixture','orphan','ok',1900)")

    def test_aggregate_metrics_are_bounded_and_read_only(self):
        before=self.path.read_bytes()
        ok, metrics=collect(self.path,now=2000)
        self.assertTrue(ok)
        for state,count in (("healthy",2),("check_failed",1),("stale",1),
                            ("not_enrolled",1),("not_configured",1),("unknown",4)):
            self.assertIn('infraops_soak_queue_adapter_profiles{status="'+state+'"} '+str(count)+'\n',metrics)
        self.assertNotIn("private-",metrics)
        self.assertNotIn("orphan",metrics)
        self.assertEqual(self.path.read_bytes(),before)

    def test_missing_check_schema_does_not_report_healthy_zero(self):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("DROP TABLE integration_check_status")
        ok,metrics=collect(self.path,now=2000)
        self.assertTrue(ok)
        self.assertIn("infraops_soak_queue_adapter_health_schema_available 0",metrics)
        self.assertNotIn("infraops_soak_queue_adapter_profiles{",metrics)
