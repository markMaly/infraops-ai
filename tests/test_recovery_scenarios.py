import unittest
from unittest.mock import Mock
from resolver.recovery_scenarios import recovery_scenario,recovery_scenario_assess,recovery_scenario_observe

class RecoveryScenarioTests(unittest.TestCase):
    def test_dns_peers_are_independent_recovery_candidates(self):
        observations={k:{"process":"stopped","application":"unhealthy"} for k in ("dns1","dns2")}
        result=recovery_scenario_assess("dns-redundancy-v1",observations)
        self.assertEqual([x["status"] for x in result["findings"]],["recovery_candidate_operator_review","recovery_candidate_operator_review"])
        self.assertEqual(result["authority"],"none")
        self.assertFalse(result["automatic_replay"])
        self.assertEqual([s["depends_on"] for s in recovery_scenario("dns-redundancy-v1")["steps"]],[[],[]])

    def test_monitoring_unknown_upstream_blocks_downstream(self):
        observations={k:{"process":"stopped","application":"unhealthy"} for k in ("prometheus","loki","alloy","grafana")}
        observations["prometheus"]={"process":"unknown","application":"unknown"}
        result=recovery_scenario_assess("monitoring-recovery-v1",observations)
        self.assertEqual([x["status"] for x in result["findings"]],["evidence_unavailable_or_conflicting","recovery_candidate_operator_review","dependency_blocked","dependency_blocked"])

    def test_monitoring_process_not_enough_for_health(self):
        targets={k:k for k in ("prometheus","loki","alloy","grafana")}
        docker=Mock(side_effect=lambda k:{"service":k,"running":True,"status":"running"})
        health=Mock(return_value={"status":"unknown"})
        service=Mock()
        result=recovery_scenario_observe("monitoring-recovery-v1",targets,service,docker,health)
        self.assertFalse(result["healthy"])
        self.assertEqual(docker.call_count,4)
        self.assertEqual(health.call_count,4)
        service.assert_not_called()

    def test_dns_identity_mismatch_never_observed(self):
        targets={"dns1":{"kind":"technitium","dns_server":"dns2"},"dns2":{"kind":"technitium","dns_server":"dns2"}}
        service=Mock(return_value={"status":"healthy","independent_health":True})
        result=recovery_scenario_observe("dns-redundancy-v1",targets,service,Mock(),Mock())
        self.assertFalse(result["healthy"])
        service.assert_called_once_with(targets["dns2"])

    def test_compiled_contract_stable_and_not_write_authority(self):
        first=recovery_scenario("dns-redundancy-v1")
        first["steps"][0]["target"]="modified"
        second=recovery_scenario("dns-redundancy-v1")
        self.assertEqual(first["contract_sha256"],second["contract_sha256"])
        self.assertEqual(second["steps"][0]["target"],"dns1")
        self.assertFalse(second["rollback_authorized"])
        with self.assertRaises(ValueError):
            recovery_scenario("arbitrary")
