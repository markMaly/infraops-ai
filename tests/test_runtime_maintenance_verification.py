import hashlib
import time
import unittest
from unittest.mock import Mock
import test_upgrade_v232 as legacy
from resolver.maintenance_recovery import maintenance_target_key
from resolver.network_auto import network_target_key,network_operation_matches
from resolver.infrastructure_knowledge import repair_runbook_classification

class MaintenanceRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.f=legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.env=self.f.env
        for fn in (maintenance_target_key,network_target_key,network_operation_matches,repair_runbook_classification):
            self.env[fn.__name__]=fn
        self.f.event()
        self.settings=dict(self.env["RESOLVER_DEFAULTS"])
    def prepare(self,scope,age=20):
        dispatch=hashlib.sha256(("alert-1:"+scope+":1").encode()).hexdigest()
        self.f.phase("verifying",operation=dispatch,attempts=1,attempt_at=time.time()-age)
        return dispatch
    def audit(self,target,dispatch):
        return {"id":dispatch,"kind":"automatic_enrolled_maintenance","status":"executed","approval_source":"full_auto","request":{"selector":target["device"],"maintenance_kind":target["kind"],"resource":target["resource"],"operation":"Run fixed accepted maintenance helper"},"results":{"transaction_status":"process_verified","helper_verified":True}}
    def maintenance_tick(self,target,audit):
        self.f.rpc.return_value=[audit]
        self.env["resolver_maintenance_observe"]=Mock(return_value={"status":"healthy","sample_time":time.time()})
        self.env["resolver_maintenance_tick"](self.f.case(),target,self.settings)
    def test_all_maintenance_types_require_exact_proof(self):
        dispatch=self.prepare("maintenance")
        for kind,device,resource in (("plex","nas","plex"),("certificate","dns1","dns.example"),("fibaro","hc3","123"),("wan","core","multiwan")):
            target={"kind":kind,"device":device,"resource":resource}
            audit=self.audit(target,dispatch)
            with self.subTest(kind=kind):
                for bad in (dict(audit,results={}),dict(audit,approval_source="manual"),dict(audit,request=dict(audit["request"],resource="wrong")),dict(audit,request="invalid")):
                    self.maintenance_tick(target,bad)
                    self.assertEqual(self.f.case()["phase"],"verifying")
                    self.assertEqual(self.f.rows("resolver_memory"),[])
        self.maintenance_tick(target,audit)
        self.assertEqual(self.f.case()["phase"],"verification_review")
        self.assertEqual(len(self.f.rows("resolver_memory")),1)
    def test_maintenance_stale_dispatch_escalates(self):
        self.prepare("maintenance",age=200)
        self.f.phase("verifying",operation="b"*64)
        target={"kind":"plex","device":"nas","resource":"plex"}
        self.maintenance_tick(target,self.audit(target,"b"*64))
        self.assertEqual(self.f.case()["phase"],"escalated")
        self.assertEqual(self.f.rows("resolver_memory"),[])
    def test_network_rejects_unverified_configuration(self):
        dispatch=self.prepare("network")
        target={"device":"sw","interface":"ether5","probe":"endpoint"}
        audit={"id":dispatch,"kind":"automatic_access_enable","status":"executed","approval_source":"full_auto","request":{"selector":"sw","interface":"ether5","operation":"Enable enrolled access port"},"before":{"object_id":"*A","disabled":True},"results":{"transaction_status":"process_verified","configuration_verified":True}}
        self.env["network_auto_observe"]=Mock(return_value={"status":"healthy","object_id":"*A","sample_time":time.time()})
        self.f.rpc.return_value=[dict(audit,results={})]
        self.env["resolver_network_auto_tick"](self.f.case(),target,self.settings)
        self.assertEqual(self.f.case()["phase"],"verifying")
        self.assertEqual(self.f.rows("resolver_memory"),[])
        self.f.rpc.return_value=[audit]
        self.env["resolver_network_auto_tick"](self.f.case(),target,self.settings)
        self.assertEqual(self.f.case()["phase"],"verification_review")
        self.assertEqual(len(self.f.rows("resolver_memory")),1)
    def test_maintenance_spontaneous_recovery_not_learned(self):
        target={"kind":"plex","device":"nas","resource":"plex"}
        self.f.phase("resolving")
        self.maintenance_tick(target,{})
        self.assertEqual(self.f.case()["phase"],"verification_review")
        self.assertEqual(self.f.rows("resolver_memory"),[])
        self.assertEqual(self.f.rows("resolver_outcomes")[0][3],"observed_recovery")
