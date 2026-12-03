import unittest
from unittest.mock import Mock
from resolver.service_recovery import service_recovery_enrollment,match_service_recovery,service_recovery_observe,service_recovery_proposal

class ServiceRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.target={"instance":"dns1:9100","device":"dns1","kind":"technitium","dns_server":"dns1","probe_domain":"test.example","expected_address":"192.168.7.36"}
        self.enrollment=service_recovery_enrollment([self.target])
        self.labels={"instance":"dns1:9100","alertname":"InfraOps Technitium stopped","infraops_action":"recover_technitium"}
    def test_exact_enrollment_and_action(self):
        self.assertEqual(match_service_recovery(self.labels,self.enrollment),self.target)
        for labels in (dict(self.labels,instance="other"),dict(self.labels,infraops_action="shell")):
            self.assertIsNone(match_service_recovery(labels,self.enrollment))
    def test_invalid_enrollment(self):
        for entries in ([dict(self.target,device="bad;cmd")],[dict(self.target,dns_server="other")],[self.target,self.target]):
            with self.assertRaises(ValueError):
                service_recovery_enrollment(entries)
    def test_direct_dns_verification(self):
        rpc=Mock(return_value={"device":"dns1","exit_code":0,"service":{"LoadState":"loaded","ActiveState":"active"}})
        dns=Mock(return_value={"server":"dns1","rcode":0,"truncated":False,"answers":["192.168.7.36"]})
        self.assertEqual(service_recovery_observe(self.target,rpc,dns)["status"],"healthy")
        dns.return_value["answers"]=["192.168.7.1"]
        self.assertEqual(service_recovery_observe(self.target,rpc,dns)["status"],"unknown")
    def test_stopped_and_no_dns_response(self):
        rpc=Mock(return_value={"device":"dns1","exit_code":0,"service":{"LoadState":"loaded","ActiveState":"failed"}})
        dns=Mock(return_value={"server":"dns1","error":"TimeoutError"})
        self.assertEqual(service_recovery_observe(self.target,rpc,dns)["status"],"stopped")
        dns.return_value={"server":"dns2","error":"TimeoutError"}
        self.assertEqual(service_recovery_observe(self.target,rpc,dns)["status"],"unknown")
    def test_manual_proposal_only(self):
        rpc=Mock(return_value={"id":"operation","status":"pending"})
        self.assertEqual(service_recovery_proposal(self.target,rpc)["status"],"pending")
        rpc.assert_called_once_with({"_ui":"propose_ssh_service_restart","device":"dns1"})
        rpc.return_value={"id":"operation","status":"executed"}
        with self.assertRaises(RuntimeError):
            service_recovery_proposal(self.target,rpc)
    def test_linux_process_not_independent_health(self):
        target=dict(self.target,kind="ubuntu",dns_server="",probe_domain="",expected_address="")
        rpc=Mock(return_value={"device":"dns1","exit_code":0,"service":{"LoadState":"loaded","ActiveState":"active"}})
        dns=Mock()
        self.assertEqual(service_recovery_observe(target,rpc,dns),{"status":"process_active","independent_health":False})
        dns.assert_not_called()
