import unittest
from unittest.mock import Mock
from resolver.recovery_scenarios import recovery_scenario,recovery_scenario_assess,recovery_scenario_observe
from resolver.monitoring_direct_health import monitoring_direct_health,MONITORING_DIRECT_ENDPOINTS
from resolver.rollback_engine import production_rollback_status,PRODUCTION_ROLLBACK_ADAPTERS
import urllib.error

class MonitoringForwardScenarioTests(unittest.TestCase):
    def test_complete_monitoring_stack_outage_candidates(self):
        observations={k:{"process":"stopped","application":"unhealthy"} for k in ("prometheus","loki","alloy","grafana")}
        result=recovery_scenario_assess("monitoring-recovery-v1",observations)
        self.assertEqual([x["status"] for x in result["findings"]],
            ["recovery_candidate_operator_review","recovery_candidate_operator_review","dependency_blocked","dependency_blocked"])

    def test_prometheus_stopped_does_not_block_loki_candidate(self):
        observations={
            "prometheus":{"process":"stopped","application":"unhealthy"},
            "loki":{"process":"stopped","application":"unhealthy"},
            "alloy":{"process":"running","application":"healthy"},
            "grafana":{"process":"running","application":"healthy"},
        }
        result=recovery_scenario_assess("monitoring-recovery-v1",observations)
        self.assertEqual(result["findings"][0]["status"],"recovery_candidate_operator_review")
        self.assertEqual(result["findings"][1]["status"],"recovery_candidate_operator_review")

    def test_stale_or_unknown_blackbox_never_healthy(self):
        targets={k:k for k in ("prometheus","loki","alloy","grafana")}
        docker=Mock(side_effect=lambda k:{"service":k,"running":True,"status":"running"})
        health=Mock(return_value={"status":"unknown"})
        result=recovery_scenario_observe("monitoring-recovery-v1",targets,Mock(),docker,health)
        self.assertFalse(result["healthy"])
        self.assertEqual([f["status"] for f in result["findings"]],
            ["evidence_unavailable_or_conflicting","evidence_unavailable_or_conflicting","dependency_blocked","dependency_blocked"])

    def test_container_identity_mismatch_never_observed_healthy(self):
        targets={k:k for k in ("prometheus","loki","alloy","grafana")}
        docker=Mock(side_effect=lambda k:{"service":"other","running":False,"status":"exited","id":"a"*64})
        health=Mock(return_value={"status":"unhealthy"})
        result=recovery_scenario_observe("monitoring-recovery-v1",targets,Mock(),docker,health)
        self.assertFalse(result["healthy"])

    def test_production_rollback_registry_stays_empty(self):
        status=production_rollback_status()
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS,{})
        self.assertFalse(status["production_execution_enabled"])
        self.assertFalse(status["mock_adapters_registered"])
        for kind in ("mikrotik","ubuntu_systemd","technitium","docker_monitoring","qnap_plex","cloudflare","fibaro","wan"):
            self.assertIn(kind,status["physical_blockers"])
            self.assertFalse(status["physical_blockers"][kind]["rollback_supported"])

    def test_dns_timeout_remains_unknown_not_failure(self):
        opener=Mock()
        opener.open.side_effect=urllib.error.URLError("Name or service not known")
        self.assertEqual(monitoring_direct_health("prometheus",opener)["status"],"unknown")
        self.assertEqual(monitoring_direct_health("loki",opener)["status"],"unknown")
