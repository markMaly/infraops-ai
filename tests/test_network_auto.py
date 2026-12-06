import unittest
from unittest.mock import Mock
from resolver.network_auto import network_auto_enrollment,match_network_auto,network_auto_impact,network_auto_observe,network_operation_matches,network_target_key
from resolver.repair_planner import build_repair_plan
from resolver.recovery_orchestration import recovery_target

class NetworkAutoTests(unittest.TestCase):
    def setUp(self):
        self.target={"instance":"sw:1","device":"sw","interface":"ether5","probe":"endpoint","topology_target":"port5"}
        self.state={"status":"observed","device":"sw","interface":"ether5","object_id":"*A","disabled":True,"running":False}
        self.rpc=Mock(return_value=self.state)
    def test_explicit_access_only(self):
        enroll=network_auto_enrollment([self.target])
        spec=dict(self.target,role="access",expected_enabled=True)
        self.assertEqual(match_network_auto(spec,enroll),self.target)
        for role in ("wan","uplink","management","standby"):
            self.assertIsNone(match_network_auto(dict(spec,role=role),enroll))
        self.assertIsNone(match_network_auto(dict(spec,expected_enabled=False),enroll))
    def test_duplicate_enrollment(self):
        with self.assertRaises(ValueError):
            network_auto_enrollment([self.target,dict(self.target,instance="other")])
    def test_topology_requires_explicit_parent_and_no_protected_dependents(self):
        graph={"port5":["sw"],"endpoint":["port5"]}
        self.assertTrue(network_auto_impact(self.target,graph,[],[],management_verified=True))
        self.assertFalse(network_auto_impact(self.target,graph,[],[],management_verified=False))
        self.assertFalse(network_auto_impact(self.target,graph,[],["endpoint"],management_verified=True))
        self.assertFalse(network_auto_impact(self.target,{},[],[],management_verified=True))
        self.assertFalse(network_auto_impact(self.target,{"port5":[]},[],[],management_verified=True))
    def test_independent_failure_and_recovery(self):
        self.assertEqual(network_auto_observe(self.target,self.rpc,lambda:{"status":"unhealthy"})["status"],"repair_candidate")
        self.assertEqual(network_auto_observe(self.target,self.rpc,lambda:{"status":"unknown"})["status"],"unknown")
        self.rpc.return_value=dict(self.state,disabled=False,running=False)
        self.assertEqual(network_auto_observe(self.target,self.rpc,lambda:{"status":"unhealthy"})["status"],"physical_link_down")
        self.rpc.return_value=dict(self.state,disabled=False,running=True)
        self.assertEqual(network_auto_observe(self.target,self.rpc,lambda:{"status":"healthy","sample_time":123})["status"],"healthy")
    def test_operation_identity(self):
        op={"id":"op","kind":"automatic_access_enable","status":"executed","approval_source":"full_auto","results":{"transaction_status":"process_verified","configuration_verified":True},"request":{"selector":"sw","interface":"ether5","operation":"Enable enrolled access port"},"before":self.state}
        self.assertTrue(network_operation_matches(self.target,{"object_id":"*A"},op,"op"))
        self.assertFalse(network_operation_matches(self.target,{"object_id":"*B"},op,"op"))
        self.assertFalse(network_operation_matches(self.target,{"object_id":"*A"},dict(op,results={}),"op"))
        self.assertFalse(network_operation_matches(self.target,{"object_id":"*A"},dict(op,approval_source="manual"),"op"))
        self.assertFalse(network_operation_matches(self.target,{"object_id":"*A"},dict(op,status="pending"),"op"))
    def test_reservation_and_plan_target(self):
        key=network_target_key(self.target)
        self.assertEqual(build_repair_plan("network",key)["target"],key)
        self.assertEqual(recovery_target("network",key),"network:"+key)
        self.assertNotEqual(key,network_target_key(dict(self.target,interface="ether6")))
