import tempfile
import unittest
from pathlib import Path
from resolver.wan_health import wan_collect,wan_snapshot
from resolver.multiwan_intelligence import multiwan_collect,multiwan_snapshot
from resolver.wan_autonomous_healing import wan_autonomous_collect,wan_autonomous_snapshot

class WanChaosTests(unittest.TestCase):
    def test_old_healthy_measurement_cannot_replace_newer_failure(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            spec={"id":"starlink","expected_active":True,"probes":["a","b","c"],"dns_probe":"dns"}
            wan_collect(db,[spec],lambda p,n:(0,100),100)
            wan_collect(db,[spec],lambda p,n:(1,99),101)
            self.assertEqual(wan_snapshot(db,101)[0]["status"],"path_unreachable")
    def test_cached_backup_health_expires_without_new_collection(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            enrollment=[{"id":"starlink","role":"primary","wan_health_id":"s","interface":"ether1","marks":[]},{"id":"teltonika","role":"backup","wan_health_id":"t","interface":"ether2","marks":[]}]
            rows=[{"id":"s","status":"path_unreachable","observed":100,"sample_times":{"a":100}},{"id":"t","status":"healthy","observed":100,"sample_times":{"b":100}}]
            multiwan_collect(db,enrollment,rows,now=100)
            self.assertEqual(multiwan_snapshot(db,101)["paths"]["teltonika"]["wan_status"],"healthy")
            stale=multiwan_snapshot(db,221)
            self.assertEqual(stale["paths"]["teltonika"]["wan_status"],"unknown")
            self.assertFalse(any(r["action"]=="verify_failover_duration_and_failback" for r in stale["recommendations"]))
    def test_missing_collector_invalidates_old_failback(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            wan_autonomous_collect(db,{"failover":{"failback_ready":True}},now=100)
            wan_autonomous_collect(db,None,now=101)
            snap=wan_autonomous_snapshot(db,101)
            self.assertEqual(snap["status"],"unavailable")
            self.assertIsNone(snap["failover"])
