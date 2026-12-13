import unittest
from unittest.mock import Mock
from resolver.service_recovery import service_recovery_enrollment,match_service_recovery,service_recovery_observe,service_recovery_proposal

class ServiceRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.target={"instance":"dns1:9100","device":"dns1","kind":"technitium","dns_server":"dns1","probe_domain":"test.example","expected_address":"192.168.7.36","unit":"dns.service"}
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
        rpc=Mock(return_value={"device":"dns1","unit":"dns.service","exit_code":0,"service":{"LoadState":"loaded","ActiveState":"active"}})
        dns=Mock(return_value={"server":"dns1","rcode":0,"truncated":False,"answers":["192.168.7.36"]})
        healthy=service_recovery_observe(self.target,rpc,dns)
        self.assertEqual(healthy["status"],"healthy")
        self.assertEqual(healthy["process_status"],"active")
        self.assertEqual(healthy["dns_health"],"healthy")
        dns.return_value["answers"]=["192.168.7.1"]
        active_unhealthy=service_recovery_observe(self.target,rpc,dns)
        self.assertEqual(active_unhealthy["status"],"process_active")
        self.assertEqual(active_unhealthy["dns_health"],"unhealthy")
        self.assertFalse(active_unhealthy["independent_health"])
    def test_stopped_and_no_dns_response(self):
        rpc=Mock(return_value={"device":"dns1","unit":"dns.service","exit_code":0,"service":{"LoadState":"loaded","ActiveState":"failed"}})
        dns=Mock(return_value={"server":"dns1","error":"TimeoutError"})
        stopped=service_recovery_observe(self.target,rpc,dns)
        self.assertEqual(stopped["status"],"stopped")
        self.assertEqual(stopped["process_status"],"stopped")
        self.assertEqual(stopped["dns_health"],"unreachable")
        dns.return_value={"server":"dns2","error":"TimeoutError"}
        self.assertEqual(service_recovery_observe(self.target,rpc,dns)["status"],"unknown")
    def test_active_process_dns_unreachable_is_process_active(self):
        rpc=Mock(return_value={"device":"dns1","unit":"dns.service","exit_code":0,"service":{"LoadState":"loaded","ActiveState":"active"}})
        dns=Mock(return_value={"server":"dns1","error":"TimeoutError"})
        obs=service_recovery_observe(self.target,rpc,dns)
        self.assertEqual(obs["status"],"process_active")
        self.assertEqual(obs["process_status"],"active")
        self.assertEqual(obs["dns_health"],"unreachable")
        self.assertFalse(obs["independent_health"])
        from resolver.service_recovery import service_recovery_restart_indicated
        self.assertTrue(service_recovery_restart_indicated(obs,self.target))
        self.assertFalse(service_recovery_restart_indicated({"status":"stopped","process_status":"stopped","dns_health":"unreachable","independent_health":False},self.target))
    def test_manual_proposal_only(self):
        rpc=Mock(return_value={"id":"a"*64,"status":"pending"})
        self.assertEqual(service_recovery_proposal(self.target,rpc,"a"*64)["status"],"pending")
        rpc.assert_called_once_with({"_ui":"propose_bound_ssh_service_restart","device":"dns1","expected_unit":"dns.service","dispatch_id":"a"*64})
        rpc.return_value={"id":"operation","status":"executed"}
        with self.assertRaises(RuntimeError):
            service_recovery_proposal(self.target,rpc,"a"*64)
    def test_linux_process_not_independent_health(self):
        target=dict(self.target,kind="ubuntu",dns_server="",probe_domain="",expected_address="")
        rpc=Mock(return_value={"device":"dns1","unit":"dns.service","exit_code":0,"service":{"LoadState":"loaded","ActiveState":"active"}})
        dns=Mock()
        self.assertEqual(
            service_recovery_observe(target,rpc,dns),
            {"status":"process_active","process_status":"active","dns_health":"not_applicable","independent_health":False,"unit":"dns.service"},
        )
        dns.assert_not_called()

    def test_operation_identity_matches_exact_service(self):
        from resolver.service_recovery import service_operation_matches
        ident="a"*64
        unit="dns.service"
        operation={"id":ident,"kind":"automatic_service_start","approval_source":"full_auto","request":{"selector":"dns1","unit":unit,"operation":"Start stopped systemd service"}}
        self.assertTrue(service_operation_matches(operation,self.target,ident,ident,unit))
        self.assertFalse(service_operation_matches(operation,self.target,ident,"b"*64,unit))
        self.assertFalse(service_operation_matches(operation,self.target,ident,ident,"other.service"))
        self.assertFalse(service_operation_matches(operation,dict(self.target,device="dns2"),ident,ident,unit))
        self.assertFalse(service_operation_matches(dict(operation,kind="other"),self.target,ident,ident,unit))
        self.assertFalse(service_operation_matches(operation,self.target,ident,ident,None))
    def test_manual_restart_is_distinct_from_automatic_start(self):
        from resolver.service_recovery import service_operation_matches
        ident="a"*64
        operation={"id":ident,"kind":"bound_service_restart","status":"executed","approval_source":"manual","results":{"process_verified":True,"transaction_status":"process_verified"},"request":{"selector":"dns1","unit":"dns.service","operation":"Restart systemd service"}}
        self.assertTrue(service_operation_matches(operation,self.target,ident,"a"*64,"dns.service"))
        self.assertFalse(service_operation_matches(dict(operation,request=dict(operation["request"],operation="Set Fibaro switch")),self.target,ident,"a"*64,"dns.service"))
    def test_unit_projection_preserved(self):
        rpc=Mock(return_value={"device":"dns1","unit":"dns.service","exit_code":0,"service":{"LoadState":"loaded","ActiveState":"active"}})
        dns=Mock(return_value={"server":"dns1","rcode":0,"truncated":False,"answers":["192.168.7.36"]})
        self.assertEqual(service_recovery_observe(self.target,rpc,dns)["unit"],"dns.service")


    def test_dns_failure_preserves_unit_identity(self):
        rpc=Mock(return_value={"device":"dns1","unit":"dns.service","exit_code":0,"service":{"LoadState":"loaded","ActiveState":"failed"}})
        for dns in (Mock(side_effect=TimeoutError),Mock(return_value={"server":"dns2"}),Mock(return_value={"server":"dns1","error":"TimeoutError"})):
            self.assertEqual(service_recovery_observe(self.target,rpc,dns)["unit"],"dns.service")

    def test_identity_unavailable_is_not_mismatch(self):
        from resolver.service_recovery import service_operation_identity
        ident="a"*64
        op={"id":ident,"kind":"automatic_service_start","approval_source":"full_auto","request":{"selector":"dns1","unit":"dns.service","operation":"Start stopped systemd service"}}
        self.assertEqual(service_operation_identity(None,self.target,ident,ident,None),"unavailable")
        self.assertEqual(service_operation_identity(op,self.target,ident,ident,None),"unavailable")
        self.assertEqual(service_operation_identity(op,self.target,ident,ident,"dns.service"),"matched")
        self.assertEqual(service_operation_identity(op,self.target,ident,ident,"other.service"),"mismatch")
        self.assertEqual(service_operation_identity(dict(op,kind="other"),self.target,ident,ident,None),"mismatch")


    def test_wrong_unit_is_never_healthy_or_repairable(self):
        rpc=Mock(return_value={"device":"dns1","unit":"other.service","exit_code":0,"service":{"LoadState":"loaded","ActiveState":"active"}})
        dns=Mock()
        obs=service_recovery_observe(self.target,rpc,dns)
        self.assertEqual(obs["status"],"unknown")
        self.assertEqual(obs.get("process_status"),"unknown")
        dns.assert_not_called()
        target=dict(self.target)
        del target["unit"]
        with self.assertRaises(ValueError):
            service_recovery_enrollment([target])

    def test_executed_operation_requires_durable_process_verification(self):
        from resolver.service_recovery import service_operation_identity
        ident="a"*64
        op={"id":ident,"kind":"automatic_service_start","approval_source":"full_auto","status":"executed","request":{"selector":"dns1","unit":"dns.service","operation":"Start stopped systemd service"}}
        for results in (None,{},{"process_verified":True},{"process_verified":True,"transaction_status":"uncertain"}):
            self.assertEqual(service_operation_identity(dict(op,results=results),self.target,ident,ident,"dns.service"),"mismatch")
        self.assertEqual(service_operation_identity(dict(op,results={"process_verified":True,"transaction_status":"process_verified"}),self.target,ident,ident,"dns.service"),"matched")

    def test_duplicate_physical_service_enrollment_rejected(self):
        for device in ("dns1","DNS1"):
            with self.subTest(device=device),self.assertRaises(ValueError):
                service_recovery_enrollment([self.target,dict(self.target,instance="other:9100",device=device)])

    def test_distinct_units_can_be_enrolled(self):
        result=service_recovery_enrollment([self.target,dict(self.target,instance="other:9100",unit="other.service")])
        self.assertEqual(len(result),2)

    def test_invalid_exit_code_never_verifies_service(self):
        for code in (False,0.0,"0",None):
            rpc=Mock(return_value={"device":"dns1","unit":"dns.service","exit_code":code,"service":{"LoadState":"loaded","ActiveState":"active"}})
            dns=Mock()
            obs=service_recovery_observe(self.target,rpc,dns)
            self.assertEqual(obs["status"],"unknown")
            dns.assert_not_called()

    def test_mixed_dns_answers_and_invalid_rcode_never_verify_service(self):
        rpc=Mock(return_value={"device":"dns1","unit":"dns.service","exit_code":0,"service":{"LoadState":"loaded","ActiveState":"active"}})
        for answers,rcode in ((["192.168.7.36","192.168.7.1"],0),(["192.168.7.36"],False),(["192.168.7.36"],0.0),([],0)):
            with self.subTest(answers=answers,rcode=rcode):
                dns=Mock(return_value={"server":"dns1","rcode":rcode,"truncated":False,"answers":answers})
                result=service_recovery_observe(self.target,rpc,dns)
                # Active unit + bad DNS evidence ⇒ process_active (restart), never healthy/start.
                self.assertEqual(result["status"],"process_active")
                self.assertEqual(result["dns_health"],"unhealthy")
                self.assertFalse(result["independent_health"])
