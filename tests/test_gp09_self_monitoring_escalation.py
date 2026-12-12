import time
import unittest
from unittest.mock import patch

from test_jira_early_lifecycle import EarlyJiraTests


class SelfMonitoringAcceptanceTests(unittest.TestCase):
    def setUp(self):
        harness = EarlyJiraTests("test_open_then_complete_same_ticket")
        self.addCleanup(harness.doCleanups)
        harness.setUp()
        self.f = harness.fixture
        self.env = harness.env
        self.client = harness.client

    def labels(self):
        # Even labels matching an enrolled recovery runbook must not
        # authorize a write when the alert is diagnostic only.
        return {"alertname": "InfraOps Alloy stopped",
                "infraops_action": "start_alloy",
                "component": "infraops-soak", "remediation": "manual_review"}

    def test_self_monitoring_recurrence_reuses_ticket(self):
        stamp = time.time() - 10
        self.f.event(received=stamp, labels=self.labels())
        self.f.tick()
        self.assertEqual(self.f.case()["phase"], "escalated")
        self.assertEqual(self.f.case()["attempts"], 0)
        self.env["resolver_jira_publish"]()
        self.f.event(received=stamp + 1, labels=self.labels())
        self.f.tick()
        self.env["resolver_jira_publish"]()
        self.client.append_episode.assert_called_once()
        self.f.event("resolved", received=stamp + 2, labels=self.labels())
        self.assertEqual(self.f.case()["grafana"], "resolved")
        self.assertEqual(self.f.case()["phase"], "escalated")
        self.f.event(received=stamp + 3, labels=self.labels())
        self.f.tick()
        self.env["resolver_jira_publish"]()
        self.assertEqual(self.f.case()["generation"], 2)
        self.client.create_incident.assert_called_once()
        self.assertEqual(self.client.append_episode.call_count, 2)
        self.f.rpc.assert_not_called()
        self.f.ai.assert_not_called()

    def test_ambiguous_jira_delivery_is_not_replayed(self):
        self.f.event(labels=self.labels())
        self.f.tick()
        self.client.create_incident.side_effect = TimeoutError
        self.env["resolver_jira_publish"]()
        self.env["resolver_jira_publish"]()
        self.client.create_incident.assert_called_once()
        self.client.append_episode.assert_not_called()
        self.assertEqual(self.f.rows("jira_delivery")[0][2], "uncertain")
        self.f.rpc.assert_not_called()
        self.f.ai.assert_not_called()
