"""Repeat real recovery regressions with isolated fixtures and blocked network."""
import os
import unittest
from unittest.mock import patch

import test_worker_supervisor as workers
import test_upgrade_v232 as resolver
import test_jira_early_lifecycle as jira


class FaultSoakTests(unittest.TestCase):
    def test_repeated_fault_recovery(self):
        rounds = int(os.environ.get("INFRAOPS_FAULT_ROUNDS", "3"))
        self.assertTrue(1 <= rounds <= 1000)
        scenarios = (
            (workers.SupervisorTests, "test_restart_reconciliation_failure_prevents_replacement"),
            (workers.SupervisorTests, "test_stalled_live_worker_is_reported_once_and_never_replaced"),
            (resolver.ResolverTests, "test_ai_failure_keeps_incident_open_without_writes"),
            (resolver.ResolverTests, "test_worker_heartbeat_staleness_and_error_recovery"),
            (jira.EarlyJiraTests, "test_read_only_search_timeout_retries_after_cooldown"),
            (jira.EarlyJiraTests, "test_uncertain_early_open_reconciles_via_search_without_create"),
            (jira.EarlyJiraTests, "test_lost_comment_response_reconciles_without_replay"),
        )
        with patch("socket.socket.connect", side_effect=AssertionError("Network prohibited")), patch(
            "socket.socket.connect_ex", side_effect=AssertionError("Network prohibited")
        ):
            for cycle in range(rounds):
                for case, name in scenarios:
                    with self.subTest(cycle=cycle, scenario=name):
                        result = unittest.TestResult()
                        case(name).run(result)
                        self.assertEqual(result.testsRun, 1)
                        self.assertFalse(result.skipped)
                        self.assertTrue(result.wasSuccessful(), str(result.errors + result.failures))
        print("Fault soak completed:", rounds, "rounds", len(scenarios), "scenarios", flush=True)
