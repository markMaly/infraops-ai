import json
import sqlite3
import tempfile
import unittest
from pathlib import Path
from resolver.preventive_maintenance import maintenance_signal,maintenance_collect_signals,maintenance_update,maintenance_snapshot

class MaintenanceTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
    def signal(self,status,t):
        return maintenance_signal("certificate","dns1",status,t,t)
    def test_dedup_and_recurrence(self):
        self.assertEqual(maintenance_snapshot(self.db),[])
        for t in (100,110,120):
            maintenance_update(self.db,[self.signal("expiring",t)],t)
        self.assertEqual(maintenance_snapshot(self.db,120)[0]["occurrences"],1)
        maintenance_update(self.db,[self.signal("healthy",130)],130)
        self.assertEqual(maintenance_snapshot(self.db,130)[0]["state"],"cleared_observed")
        maintenance_update(self.db,[self.signal("expired",140)],140)
        item=maintenance_snapshot(self.db,140)[0]
        self.assertEqual(item["occurrences"],2)
        self.assertEqual(item["severity"],"critical")
        self.assertFalse(item["automatic_write"])
    def test_missing_evidence_never_clears(self):
        maintenance_update(self.db,[self.signal("expired",100)],100)
        maintenance_update(self.db,[],2000)
        item=maintenance_snapshot(self.db,2000)[0]
        self.assertEqual(item["state"],"open")
        self.assertTrue(item["evidence_stale"])
        self.assertIsNone(self.signal("unavailable",2000))
    def test_old_healthy_cannot_clear(self):
        maintenance_update(self.db,[self.signal("expired",120)],120)
        maintenance_update(self.db,[self.signal("healthy",110)],130)
        self.assertEqual(maintenance_snapshot(self.db,130)[0]["state"],"open")
    def test_collect_real_schema_shapes(self):
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE certificate_health(id TEXT,observed REAL,result TEXT)")
            db.execute("CREATE TABLE capacity_forecasts(id TEXT,kind TEXT,observed REAL,result TEXT)")
            db.execute("CREATE TABLE recovery_readiness(device TEXT,observed REAL,result TEXT)")
            db.execute("CREATE TABLE nas_health_latest(device TEXT,kind TEXT,resource TEXT,observed REAL,result TEXT)")
            db.execute("INSERT INTO certificate_health VALUES ('dns1',100,?)",(json.dumps({"status":"healthy","expiry":99}),))
            db.execute("INSERT INTO capacity_forecasts VALUES ('disk','disk_used_percent',100,?)",(json.dumps({"status":"projected_threshold"}),))
            db.execute("INSERT INTO recovery_readiness VALUES ('core',100,?)",(json.dumps({"status":"stale_backup"}),))
            db.execute("INSERT INTO nas_health_latest VALUES ('nas','disk_healthy','disk1',100,?)",(json.dumps({"status":"health_warning","kind":"disk_healthy","resource":"disk1","sample_time":99}),))
        signals=maintenance_collect_signals(self.db,{"certificate","capacity","backup","nas"},110)
        self.assertEqual(len(signals),4)
        maintenance_update(self.db,signals,110)
        items=maintenance_snapshot(self.db,110)
        self.assertEqual(items[0]["severity"],"critical")
        self.assertEqual(maintenance_collect_signals(self.db,set(),110),[])
    def test_repeated_episode_count(self):
        with sqlite3.connect(self.db) as db:
            db.execute("CREATE TABLE resolver_episodes(fingerprint TEXT,started REAL)")
            db.executemany("INSERT INTO resolver_episodes VALUES (?,?)",[("a"*64,t) for t in (100,110,120)])
        signals=maintenance_collect_signals(self.db,{"recurrence"},130)
        self.assertEqual(len(signals),1)
        self.assertEqual(signals[0]["status"],"repeated_incident")
    def test_invalid_signal(self):
        for args in (("unknown","dns1","expired",100,100),("certificate","bad target","expired",100,100),("certificate","dns1","expired",100,2000)):
            self.assertIsNone(maintenance_signal(*args))
    def test_capacity_uncertainty_not_recovery(self):
        self.assertIsNone(maintenance_signal("capacity","disk","stable_or_uncertain",100,100))
