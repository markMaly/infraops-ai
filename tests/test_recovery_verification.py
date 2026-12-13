from __future__ import annotations

import unittest

from resolver.application.use_cases.recovery_verification import verify_recovery_outcome


class RecoveryVerificationTests(unittest.TestCase):
    def test_verified_when_probes_pass(self):
        out = verify_recovery_outcome(
            plan_id="plan-1",
            expected_probes=["http", "dns"],
            observed_probes={"http": "ok", "dns": True},
        )
        self.assertTrue(out["verified"])
        self.assertFalse(out["physical_writes"])

    def test_fail_closed_on_missing_evidence(self):
        out = verify_recovery_outcome(
            plan_id="plan-1",
            expected_probes=["http", "dns"],
            observed_probes={"http": "ok"},
        )
        self.assertFalse(out["verified"])
        self.assertEqual(out["missing_probes"], ["dns"])

    def test_emergency_stop(self):
        out = verify_recovery_outcome(plan_id="p", expected_probes=["x"], emergency_stop=True)
        self.assertEqual(out["reason"], "emergency_stop")


if __name__ == "__main__":
    unittest.main()
