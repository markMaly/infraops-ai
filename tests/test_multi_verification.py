"""Exercise the actual runtime with durable multi-step audit and independent probes."""
import json
import os
import time
import unittest
from unittest.mock import Mock,patch
import test_upgrade_v232 as legacy

class MultiVerificationTests(unittest.TestCase):
    def setUp(self):
        self.agent=legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.addCleanup(self.agent.doCleanups)
        self.agent.setUp()
        self.agent.event()
        self.env=self.agent.env
        self.agent.phase("resolving")
        self.plan="a"*64
        self.binding={"plan":"test-plan","contract_sha256":"b"*64}
        self.probes=["dns1","dns2"]
        with legacy.connect(self.agent.db) as db:
            db.execute("INSERT OR REPLACE INTO resolver_settings VALUES (1,?)",(json.dumps(self.env["RESOLVER_DEFAULTS"]),))
        # Bind before dispatching so mark_recovery_dispatch can see the multi gate.
        self.assertTrue(self.env["resolver_bind_multi_dispatch"]("alert-1",1,self.plan,"test-plan","b"*64,self.probes))
        self.agent.phase("dispatching",attempts=1,attempt_at=time.time())
        self.stamp=time.time()-1
        events=[{"seq":i+1,"step":step,"state":state,"observed":self.stamp} for i,(step,state) in enumerate([(-1,"claimed"),(0,"applying"),(0,"verifying"),(0,"step_verified"),(1,"verified")])]
        audit={"plan_id":self.plan,"state":"verified","updated":self.stamp,"events":events,"automatic_replay":False,"authority":"none"}
        self.agent.rpc.return_value={"status":"observed","audit":audit}
        self.assertTrue(self.env["resolver_record_multi_audit"]("alert-1",1,self.plan))
        self.agent.phase("verifying",operation=self.plan,attempt_at=time.time())
        self.agent.rpc.reset_mock()
        self.flags={"INFRAOPS_MULTI_DISPATCH_ENABLED":"1","INFRAOPS_MULTI_AUDIT_ENABLED":"1","INFRAOPS_MULTI_DISPATCH_BINDINGS":json.dumps({"fp-1":self.binding}),"INFRAOPS_MULTI_HEALTH_BINDINGS":json.dumps({"fp-1":{**self.binding,"probes":self.probes}})}
        self.health=Mock(return_value={"status":"healthy","sample_time":time.time()})
        self.env["application_health"]=self.health

    def verify(self):
        self.env["resolver_multi_verification_tick"](self.agent.case(),{"verify_seconds":120})

    def test_all_fresh_probes_required_for_verified_outcome(self):
        with patch.dict(os.environ,self.flags):
            self.verify()
        self.assertEqual(self.agent.case()["phase"],"verification_review")
        self.assertEqual([x.args for x in self.health.call_args_list],[(p,self.stamp) for p in self.probes])
        self.assertEqual([r[3] for r in self.agent.rows("resolver_outcomes")],["verified_repair"])
        self.agent.rpc.assert_not_called()

    def test_stale_or_unhealthy_probe_cannot_create_positive_outcome(self):
        for observation in ({"status":"healthy","sample_time":self.stamp},{"status":"unhealthy","sample_time":time.time()},{"status":"unknown"}):
            self.health.side_effect=[{"status":"healthy","sample_time":time.time()},observation]
            with patch.dict(os.environ,self.flags):
                self.verify()
            self.assertEqual(self.agent.case()["phase"],"verifying")
            self.assertEqual(self.agent.rows("resolver_outcomes"),[])
        self.agent.rpc.assert_not_called()

    def test_changed_probe_contract_escalates_without_probe_or_write(self):
        flags={**self.flags,"INFRAOPS_MULTI_HEALTH_BINDINGS":json.dumps({"fp-1":{**self.binding,"probes":["other"]}})}
        with patch.dict(os.environ,flags):
            self.verify()
        self.assertEqual(self.agent.case()["phase"],"escalated")
        self.assertNotIn("verified_repair",[r[3] for r in self.agent.rows("resolver_outcomes")])
        self.health.assert_not_called()
        self.agent.rpc.assert_not_called()

    def test_revoked_dispatch_enrollment_never_falls_back_to_legacy_write(self):
        self.agent.due()
        with patch.dict(os.environ,{**self.flags,"INFRAOPS_MULTI_DISPATCH_ENABLED":"0","INFRAOPS_MULTI_HEALTH_BINDINGS":"{}"}):
            self.agent.tick()
        self.assertEqual(self.agent.case()["phase"],"escalated")
        self.health.assert_not_called()
        self.agent.rpc.assert_not_called()
