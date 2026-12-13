import hashlib
import time
import unittest
from unittest.mock import Mock
import test_upgrade_v232 as legacy
from resolver.service_recovery import (
    service_operation_identity,
    service_recovery_observe,
    service_recovery_proposal,
    service_recovery_restart_indicated,
)
from resolver.docker_recovery import docker_operation_matches
from resolver.infrastructure_knowledge import repair_runbook_classification

class ServiceRuntimeTests(unittest.TestCase):
    def setUp(self):
        self.f=legacy.ResolverTests("test_firing_analysis_then_planning_models_are_separate")
        self.addCleanup(self.f.doCleanups)
        self.f.setUp()
        self.env=self.f.env
        for fn in (
            service_operation_identity,
            service_recovery_observe,
            service_recovery_proposal,
            service_recovery_restart_indicated,
            docker_operation_matches,
            repair_runbook_classification,
        ):
            self.env[fn.__name__]=fn
        self.f.event()
        self.target={"device":"dns1","kind":"technitium","unit":"dns.service","dns_server":"dns1","probe_domain":"test.example","expected_address":"192.168.7.36"}
        self.settings=dict(self.env["RESOLVER_DEFAULTS"])
        self.env["dns_probe"]=Mock(return_value={"server":"dns1","rcode":0,"truncated":False,"answers":["192.168.7.36"]})
    def service_case(self,age=20):
        dispatch=hashlib.sha256(b"alert-1:service:1").hexdigest()
        self.f.phase("verifying",operation=dispatch,attempts=1,attempt_at=time.time()-age)
        return dispatch
    def audit(self,dispatch):
        return {"id":dispatch,"kind":"automatic_service_start","status":"executed","approval_source":"full_auto","request":{"selector":"dns1","unit":"dns.service","operation":"Start stopped systemd service"},"results":{"process_verified":True,"transaction_status":"process_verified"}}
    def service_tick(self,audit,unit="dns.service"):
        self.f.rpc.side_effect=lambda q: [audit] if q["_ui"]=="list" else {"device":"dns1","unit":unit,"exit_code":0,"service":{"LoadState":"loaded","ActiveState":"active"}}
        self.env["resolver_service_tick"](self.f.case(),self.target,self.settings)
    def test_verified_dns_recovery_records_exact_proof(self):
        dispatch=self.service_case()
        self.service_tick(self.audit(dispatch))
        self.assertEqual(self.f.case()["phase"],"verification_review")
        self.assertEqual(len(self.f.rows("resolver_memory")),1)
    def test_healthy_dns_cannot_validate_unverified_executor(self):
        dispatch=self.service_case()
        self.service_tick(dict(self.audit(dispatch),results={}))
        self.assertEqual(self.f.case()["phase"],"escalated")
        self.assertEqual(self.f.rows("resolver_memory"),[])
    def test_dns_wrong_unit_waits_then_escalates(self):
        dispatch=self.service_case(age=200)
        self.service_tick(self.audit(dispatch),unit="other.service")
        self.assertEqual(self.f.case()["phase"],"escalated")
        self.assertEqual(self.f.rows("resolver_memory"),[])
    def test_spontaneous_dns_health_is_not_repair(self):
        self.f.phase("resolving")
        self.service_tick({})
        self.assertEqual(self.f.case()["phase"],"verification_review")
        self.assertEqual(self.f.rows("resolver_memory"),[])
        self.assertEqual(self.f.rows("resolver_outcomes")[0][3],"observed_recovery")
    def test_docker_exact_audit_and_independent_probe(self):
        dispatch=hashlib.sha256(b"alert-1:docker:1").hexdigest()
        self.f.phase("verifying",operation=dispatch,attempts=1,attempt_at=time.time()-20)
        target={"service":"loki","probe":"loki-probe"}
        ident="a"*64
        audit={"id":dispatch,"kind":"automatic_docker_start","status":"executed","approval_source":"full_auto","request":{"selector":"loki","operation":"Start stopped container"},"before":{"id":ident,"status":"exited","running":False},"results":{"transaction_status":"process_verified","process_verified":True}}
        state={"service":"loki","id":"b"*64,"running":True}
        self.env["application_health"]=Mock(return_value={"status":"healthy","sample_time":time.time()})
        self.f.rpc.side_effect=lambda q:[audit] if q["_ui"]=="list" else state
        self.env["resolver_docker_tick"](self.f.case(),target,self.settings)
        self.assertEqual(self.f.case()["phase"],"verifying")
        self.assertEqual(self.f.rows("resolver_memory"),[])
        state["id"]=ident
        self.env["resolver_docker_tick"](self.f.case(),target,self.settings)
        self.assertEqual(self.f.case()["phase"],"verification_review")
        self.assertEqual(len(self.f.rows("resolver_memory")),1)


    def test_stale_service_verification_cannot_record_repair(self):
        self.service_case()
        stale=self.f.case()
        self.env["resolver_move"]("alert-1",1,"escalated","interrupted")
        self.assertFalse(self.env["resolver_service_verified"](stale,self.target,{"status":"healthy"}))
        self.assertEqual(self.f.rows("resolver_memory"),[])
        self.assertEqual([r[3] for r in self.f.rows("resolver_outcomes")],["escalated"])

    def test_active_unhealthy_dns_uses_restart_proposal_not_full_auto_start(self):
        """Process active + DNS unreachable ⇒ bound restart proposal; never full_auto start."""
        self.f.phase("resolving")
        self.env["resolver_config"]({**self.env["RESOLVER_DEFAULTS"], "auto_mode": "full", "emergency_stop": False})
        self.env["os_service_full_auto_enabled"] = lambda: True
        self.env["dns_probe"] = Mock(return_value={"server": "dns1", "error": "TimeoutError"})
        self.env["resolver_service_target"] = lambda labels: self.target

        def rpc(q):
            ui = q.get("_ui")
            if ui == "full_auto_service_start":
                raise AssertionError("start-must-be-stopped: full_auto start forbidden while process_active")
            if ui == "propose_bound_ssh_service_restart":
                return {"id": q["dispatch_id"], "status": "pending"}
            if ui == "ssh_host_status":
                return {
                    "device": "dns1",
                    "unit": "dns.service",
                    "exit_code": 0,
                    "service": {"LoadState": "loaded", "ActiveState": "active"},
                }
            if ui == "list":
                return []
            return {}

        self.f.rpc.side_effect = rpc
        self.env["resolver_service_tick"](self.f.case(), self.target, self.settings)
        case = self.f.case()
        self.assertEqual(case["phase"], "awaiting_approval", case)
        self.assertIsNotNone(case["operation"])
        self.assertIn("restart", (case.get("detail") or "").lower())
        self.assertFalse(
            any(c.args[0].get("_ui") == "full_auto_service_start" for c in self.f.rpc.call_args_list)
        )
        self.assertTrue(
            any(c.args[0].get("_ui") == "propose_bound_ssh_service_restart" for c in self.f.rpc.call_args_list)
        )

    def test_stopped_still_allows_full_auto_start_when_policy_full(self):
        """Start-must-be-stopped preserved: failed unit + DNS unreachable may full_auto start."""
        self.f.phase("resolving")
        self.env["resolver_config"]({**self.env["RESOLVER_DEFAULTS"], "auto_mode": "full", "emergency_stop": False})
        self.env["os_service_full_auto_enabled"] = lambda: True
        self.env["dns_probe"] = Mock(return_value={"server": "dns1", "error": "TimeoutError"})
        self.env["resolver_service_target"] = lambda labels: self.target
        dispatch_seen = []

        def rpc(q):
            ui = q.get("_ui")
            if ui == "full_auto_service_start":
                dispatch_seen.append(q["dispatch_id"])
                return {"id": q["dispatch_id"], "status": "executed"}
            if ui == "propose_bound_ssh_service_restart":
                raise AssertionError("stopped path should prefer full_auto start when policy full")
            if ui == "ssh_host_status":
                return {
                    "device": "dns1",
                    "unit": "dns.service",
                    "exit_code": 0,
                    "service": {"LoadState": "loaded", "ActiveState": "failed"},
                }
            if ui == "list":
                return []
            return {}

        self.f.rpc.side_effect = rpc
        self.env["resolver_service_tick"](self.f.case(), self.target, self.settings)
        case = self.f.case()
        self.assertEqual(case["phase"], "verifying", case)
        self.assertEqual(len(dispatch_seen), 1)
        self.assertIn("start", (case.get("detail") or "").lower())
