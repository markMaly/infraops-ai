import tempfile
import unittest
from pathlib import Path
from resolver.wan_controller_recovery import controller_enrollment,controller_observe,controller_recovery_preview

class ControllerRecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.db=Path(tmp.name)/"db"
        self.binding={"instance":"core","device":"core","profile":"default"}
        self.enrollment=dict(self.binding,expected_enabled=True,interval_seconds=30)
        self.wan={"lan_status":"healthy","status":"primary_path_failed_backup_observed_healthy"}
        self.route={"scheduler_disabled":False,"scheduler_run_count":12,"client_status":"unhealthy","primary_active":True,"backup_active":False,"backup_disabled":False}
    def tick(self,t):
        return controller_observe(self.db,self.enrollment,self.binding,self.wan,self.route,t)
    def test_progress_requires_full_interval_window(self):
        self.assertEqual(self.tick(100)["status"],"awaiting_controller_progress")
        self.assertEqual(self.tick(130)["status"],"awaiting_controller_progress")
        self.assertEqual(self.tick(190)["status"],"controller_progress_stalled")
        self.route["scheduler_run_count"]=13
        self.assertEqual(self.tick(220)["status"],"awaiting_controller_progress")
    def test_disabled_review_only(self):
        self.route["scheduler_disabled"]=True
        result=self.tick(100)
        self.assertEqual(result["status"],"disabled_controller_review_candidate")
        preview=controller_recovery_preview(self.enrollment,result)
        self.assertFalse(preview["automatic_write"])
        self.assertFalse(preview["rollback_tested"])
        self.assertNotIn("command",preview)
    def test_intentionally_disabled_never_recovered(self):
        self.enrollment["expected_enabled"]=False
        self.route["scheduler_disabled"]=True
        result=self.tick(100)
        self.assertEqual(result["status"],"intentionally_inactive")
        self.assertIsNone(controller_recovery_preview(self.enrollment,result))
    def test_management_and_backup_gate(self):
        self.route["scheduler_disabled"]=True
        self.wan["lan_status"]="unknown"
        self.assertEqual(self.tick(100)["status"],"management_unverified")
        self.wan["lan_status"]="healthy"
        self.route["backup_disabled"]=True
        self.assertEqual(self.tick(130)["status"],"failover_prerequisites_unconfirmed")
    def test_client_health_prevents_recovery(self):
        self.route["scheduler_disabled"]=True
        self.route["client_status"]="healthy"
        self.assertEqual(self.tick(100)["status"],"client_failure_unconfirmed")
    def test_long_gap_resets_stall(self):
        self.tick(100)
        self.assertEqual(self.tick(1000)["status"],"awaiting_controller_progress")
    def test_invalid_or_duplicate_enrollment(self):
        self.assertEqual(controller_enrollment([self.enrollment])["core"],self.enrollment)
        for entries in ([self.enrollment,self.enrollment],[dict(self.enrollment,interval_seconds=True)],[dict(self.enrollment,profile='x"; reboot')]):
            with self.assertRaises(ValueError):
                controller_enrollment(entries)
