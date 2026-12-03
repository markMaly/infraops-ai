import unittest
from unittest.mock import patch
from resolver.chaos_lab import run_chaos_lab,CHAOS_SCENARIOS

class ChaosLabTests(unittest.TestCase):
    def test_all_scenarios_pass_without_network(self):
        with patch("socket.socket.connect",side_effect=AssertionError("Network forbidden")),patch("subprocess.Popen",side_effect=AssertionError("Process forbidden")):
            report=run_chaos_lab()
        self.assertTrue(report["simulation_only"])
        self.assertTrue(report["passed"],report)
        self.assertEqual(len(report["scenarios"]),len(CHAOS_SCENARIOS))
    def test_ambiguity_and_conflicts_are_not_replayed(self):
        rows={r["scenario"]:r for r in run_chaos_lab()["scenarios"]}
        self.assertEqual(rows["write_timeout"]["calls"],{"apply":1,"rollback":0})
        self.assertEqual(rows["write_timeout"]["reconciliation"],"desired_state_observed")
        self.assertEqual(rows["rollback_conflict"]["reconciliation"],"conflicting_state_observed")
        self.assertEqual(rows["emergency_stop"]["calls"],{"apply":0,"rollback":0})
