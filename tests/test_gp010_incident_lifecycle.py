import os
import time
import unittest
from unittest.mock import patch

from test_end_to_end_lifecycle import EndToEndLifecycleTests as LifecycleHarness


class ProductionIncidentLifecycleTests(unittest.TestCase):
    def setUp(self):
        harness = LifecycleHarness("test_alert_to_verified_repair_and_jira_without_duplicate_dispatch")
        self.addCleanup(harness.doCleanups)
        harness.setUp()
        self.f = harness.f
        self.env = harness.env
        self.client = harness.client

    def test_ambiguous_dispatch_escalates_without_learning_or_replay(self):
        self.f.event()
        self.env["resolver_jira_open"]()
        self.f.tick()
        self.f.due()
        self.f.tick()
        self.assertEqual(self.f.case()["phase"], "resolving")
        self.f.rpc.side_effect = [
            {"id": "a" * 64, "running": False, "status": "exited"}, None
        ]
        self.f.due()
        self.f.tick()
        self.assertEqual(self.f.case()["phase"], "escalated")
        self.assertEqual(self.f.rows("resolver_memory"), [])
        self.assertEqual(self.f.rows("resolver_outcomes")[0][3], "escalated")
        self.f.event("resolved")
        for _ in range(3):
            self.f.due()
            self.f.tick()
            self.env["resolver_jira_publish"]()
        self.assertEqual(self.f.rpc.call_count, 2)
        self.client.create_incident.assert_called_once()
        self.client.append_episode.assert_called_once()
        with patch.dict(os.environ, {"INFRAOPS_JIRA_AUTO_CLOSE": "1",
                                     "INFRAOPS_JIRA_DONE_TRANSITION_ID": "31"}):
            self.env["resolver_jira_close_pending"]()
        self.client.close_verified_incident.assert_not_called()
        self.assertEqual(self.f.rows("resolver_memory"), [])

    def test_duplicate_firing_does_not_create_new_episode(self):
        stamp = time.time() - 10
        self.f.event(received=stamp)
        self.env["resolver_jira_open"]()
        self.f.tick()
        self.f.event(ident="duplicate", received=stamp + 1)
        self.env["resolver_jira_open"]()
        self.assertEqual(self.f.case()["generation"], 1)
        self.assertEqual(len(self.f.rows("resolver_episodes")), 1)
        self.client.create_incident.assert_called_once()
        self.f.rpc.assert_not_called()
