import unittest
from resolver.nas_recovery import nas_recovery_enrollment,nas_required_resources,nas_recovery_diagnose

class NasRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.target={"instance":"nas","device":"nas","service":"plex","service_probe":"plex-http","management_probe":"nas-api","pools":["pool1"],"disks":["disk1","disk2"]}
        self.rows=[{"device":"nas","kind":k,"resource":r,"status":"observed_normal","sample_time":990} for k,r in sorted(nas_required_resources(self.target))]
        self.m={"status":"healthy"}
        self.s={"status":"unhealthy"}
    def row(self,kind):
        return next(r for r in self.rows if r["kind"]==kind)
    def result(self):
        return nas_recovery_diagnose(self.target,{"resources":self.rows},self.m,self.s,1000)
    def test_review_only_when_storage_healthy(self):
        self.row("service_healthy")["status"]="health_warning"
        result=self.result()
        self.assertEqual(result["status"],"service_recovery_review_candidate")
        self.assertFalse(result["automatic_write"])
    def test_disk_or_pool_warning_veto(self):
        self.row("disk_healthy")["status"]="health_warning"
        self.assertEqual(self.result()["status"],"storage_warning")
        self.row("disk_healthy")["status"]="observed_normal"
        self.row("pool_used_percent")["status"]="capacity_warning"
        self.assertEqual(self.result()["status"],"storage_warning")
    def test_stale_or_missing_storage_veto(self):
        self.row("disk_healthy")["sample_time"]=600
        self.assertEqual(self.result()["status"],"storage_unverified")
        self.rows.remove(self.row("disk_healthy"))
        self.assertEqual(self.result()["status"],"storage_unverified")
    def test_management_unverified(self):
        self.m={"status":"unknown"}
        self.assertEqual(self.result()["status"],"management_unverified")
    def test_running_service_with_failed_external_probe(self):
        self.assertEqual(self.result()["status"],"application_unreachable")
        self.s={"status":"healthy"}
        self.assertEqual(self.result()["status"],"service_healthy")
    def test_conflicting_probe(self):
        self.row("service_healthy")["status"]="health_warning"
        self.s={"status":"healthy"}
        self.assertEqual(self.result()["status"],"service_evidence_conflict")
    def test_extra_storage_warning_and_duplicate(self):
        self.rows.append({"device":"nas","kind":"disk_healthy","resource":"extra","status":"health_warning","sample_time":990})
        self.assertEqual(self.result()["status"],"storage_warning")
        self.rows.pop()
        self.rows.append(dict(self.row("disk_healthy")))
        self.assertEqual(self.result()["status"],"storage_unverified")
    def test_enrollment_validation(self):
        self.assertEqual(nas_recovery_enrollment([self.target])["nas"],self.target)
        for t in (dict(self.target,disks=[]),dict(self.target,service="arbitrary"),dict(self.target,management_probe="plex-http")):
            with self.assertRaises(ValueError):
                nas_recovery_enrollment([t])
