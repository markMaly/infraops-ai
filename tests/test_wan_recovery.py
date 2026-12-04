import tempfile
import unittest
from pathlib import Path
from resolver.wan_health import wan_collect,wan_snapshot
from resolver.wan_recovery import wan_recovery_diagnose,wan_recovery_enrollment

class WanRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.binding={"instance":"core","primary":"starlink","backup":"5g","lan_probe":"lan"}
        self.p={"id":"starlink","status":"path_unreachable","persistent_warning":True}
        self.b={"id":"5g","status":"healthy"}
    def test_backup_healthy_is_not_authorization(self):
        result=wan_recovery_diagnose(self.binding,[self.p,self.b],{"status":"healthy"})
        self.assertEqual(result["status"],"primary_path_failed_backup_observed_healthy")
        self.assertFalse(result["automatic_write"])
    def test_dns_not_failover(self):
        self.p["status"]="dns_failure_suspected"
        self.assertEqual(wan_recovery_diagnose(self.binding,[self.p,self.b],{"status":"healthy"})["recommendation"],"diagnose_dns_without_wan_switch")
    def test_unknown_lan_blocks_conclusion(self):
        self.assertEqual(wan_recovery_diagnose(self.binding,[self.p,self.b],{"status":"unknown"})["status"],"lan_or_management_unverified")
    def test_disabled_backup(self):
        self.b["status"]="intentionally_inactive"
        self.assertEqual(wan_recovery_diagnose(self.binding,[self.p,self.b],{"status":"healthy"})["status"],"primary_failed_backup_intentionally_inactive")
    def test_duplicate_path_rejected(self):
        with self.assertRaises(ValueError):
            wan_recovery_enrollment([dict(self.binding,backup="starlink")])
    def test_repeated_sample_not_counted(self):
        spec=[{"id":"starlink","expected_active":True,"probes":["a","b","c"],"dns_probe":"d"}]
        with tempfile.TemporaryDirectory() as d:
            db=Path(d)/"db"
            for t in (1000,1030,1060):
                wan_collect(db,spec,lambda p,n:(0,999),t)
            self.assertEqual(wan_snapshot(db,1060)[0]["consecutive_observations"],1)
            for t in (1070,1080):
                wan_collect(db,spec,lambda p,n:(0,n),t)
            self.assertTrue(wan_snapshot(db,1080)[0]["persistent_warning"])
            self.assertEqual(wan_snapshot(db,1201)[0]["status"],"stale")
