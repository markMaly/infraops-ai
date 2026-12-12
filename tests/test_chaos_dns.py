import tempfile
import unittest
from pathlib import Path
from resolver.technitium_fleet import compare_fleet,technitium_fleet_collect,technitium_fleet_snapshot,technitium_fleet_enrollment
from resolver.recovery_scenarios import select_recoverable_dns_peers

class DnsChaosTests(unittest.TestCase):
    def setUp(self):
        self.enrollment=[{"device":role,"role":role,"endpoint":"https://"+role+".lan"} for role in ("dns1","dns2")]
        self.obs={"dns1":{"available":True,"observed":100,"independent_dns_health":True,"zones":["lan"]},"dns2":{"available":False,"observed":100,"zones":[]}}
    def test_api_only_and_stale_peer_are_not_verified(self):
        self.assertEqual(compare_fleet(self.obs,100)["verified_dns"],["dns1"])
        self.assertTrue(compare_fleet(self.obs,100)["sync_proposals"])
        self.obs["dns1"]["independent_dns_health"]=False
        self.assertEqual(compare_fleet(self.obs,100)["sync_proposals"],[])
        self.obs["dns1"]["independent_dns_health"]=True
        self.assertEqual(compare_fleet(self.obs,221)["verified_dns"],[])
    def test_dual_outage_and_partial_recovery(self):
        self.assertEqual(select_recoverable_dns_peers({"dns1":"unknown","dns2":"stopped"},{"dns2":True})["selected_order"],["dns2"])
        self.assertEqual(select_recoverable_dns_peers({"dns1":"healthy","dns2":"stopped"},{"dns1":True,"dns2":True})["selected_order"],["dns2"])
        self.assertFalse(select_recoverable_dns_peers({"dns1":"unknown","dns2":"unknown"},{})["redundancy_complete"])
    def test_collector_outage_clears_old_sync_proposals(self):
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            technitium_fleet_collect(db,self.enrollment,self.obs,100)
            self.assertFalse(technitium_fleet_snapshot(db,221)["fleet"]["sync_proposals"])
            technitium_fleet_collect(db,self.enrollment,None,101)
            self.assertEqual(technitium_fleet_snapshot(db,101)["fleet"]["status"],"unavailable")
    def test_same_endpoint_cannot_count_as_two_peers(self):
        with self.assertRaises(ValueError):
            technitium_fleet_enrollment([self.enrollment[0],dict(self.enrollment[1],endpoint=self.enrollment[0]["endpoint"])])
