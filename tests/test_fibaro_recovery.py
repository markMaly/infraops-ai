import unittest
from resolver.fibaro_recovery import fibaro_recovery_enrollment,fibaro_recovery_diagnose

class FibaroRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.target={"instance":"plex-qa","device":"hc3","id":123,"functional_probe":"qa-plex","dependency_probes":["plex"],"expected_enabled":True,"critical":False}
        self.resource={"id":123,"status":"reported_reachable","quick_app":True}
        self.controller={"device":"hc3","controller":"api_reachable","observed":990,"resources":[self.resource]}
        self.f={"status":"unhealthy","sample_time":990}
        self.d={"plex":{"status":"healthy","sample_time":990}}
    def result(self):
        return fibaro_recovery_diagnose(self.target,{"controllers":[self.controller]},self.f,self.d,1000)
    def test_functional_failure_review_only(self):
        result=self.result()
        self.assertEqual(result["status"],"quick_app_failure_review_candidate")
        self.assertFalse(result["automatic_write"])
    def test_upstream_failure_before_qa(self):
        self.d["plex"]["status"]="unhealthy"
        self.assertEqual(self.result()["status"],"upstream_dependency_failed")
    def test_stale_dependency(self):
        self.d["plex"]["sample_time"]=800
        self.assertEqual(self.result()["status"],"dependency_evidence_missing")
    def test_healthy_functional_probe(self):
        self.f["status"]="healthy"
        self.resource["status"]="reported_unreachable"
        self.assertEqual(self.result()["status"],"functional_health_observed")
    def test_controller_stale(self):
        self.controller["observed"]=700
        self.assertEqual(self.result()["status"],"controller_unverified")
    def test_wrong_device_type(self):
        self.resource["quick_app"]=False
        self.assertEqual(self.result()["status"],"quick_app_identity_unverified")
    def test_disabled_and_critical_protected(self):
        self.resource["status"]="disabled"
        self.assertEqual(self.result()["status"],"quick_app_disabled")
        self.resource["status"]="reported_reachable"
        self.target["critical"]=True
        self.assertEqual(self.result()["status"],"protected_quick_app")
        self.target["expected_enabled"]=False
        self.assertEqual(self.result()["status"],"intentionally_inactive")
    def test_validation(self):
        self.assertEqual(fibaro_recovery_enrollment([self.target])["plex-qa"],self.target)
        for t in (dict(self.target,id=True),dict(self.target,dependency_probes=[]),dict(self.target,dependency_probes=["qa-plex"])):
            with self.assertRaises(ValueError):
                fibaro_recovery_enrollment([t])
        with self.assertRaises(ValueError):
            fibaro_recovery_enrollment([self.target,self.target])
    def test_unknown_functional_probe(self):
        self.f["sample_time"]=800
        self.assertEqual(self.result()["status"],"functional_health_unverified")
