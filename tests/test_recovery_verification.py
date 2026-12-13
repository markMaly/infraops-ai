from __future__ import annotations

import unittest

from resolver.application.use_cases.recovery_verification import verify_recovery_outcome


class RecoveryVerificationTests(unittest.TestCase):
    def test_verified_when_probes_pass(self):
        out = verify_recovery_outcome(
            plan_id="plan-1",
            expected_probes=["http", "dns"],
            observed_probes={"http": "ok", "dns": True},
            claim_state="resolved",
            journal_outcome="verified_automatic_repair",
            independent_verified=True,
        )
        self.assertTrue(out["verified"])
        self.assertFalse(out["physical_writes"])
        self.assertEqual(out["evidence"]["contract"], "verify_recovery_outcome_v1")

    def test_fail_closed_on_missing_evidence(self):
        out = verify_recovery_outcome(
            plan_id="plan-1",
            expected_probes=["http", "dns"],
            observed_probes={"http": "ok"},
        )
        self.assertFalse(out["verified"])
        self.assertEqual(out["missing_probes"], ["dns"])

    def test_fail_closed_without_independent_claim(self):
        out = verify_recovery_outcome(
            plan_id="plan-1",
            expected_probes=["dns"],
            observed_probes={"dns": "healthy"},
            claim_state="resolved",
            journal_outcome="observed_only",
            independent_verified=False,
        )
        self.assertFalse(out["verified"])
        self.assertIn("independent_verified_claim", out["missing_probes"])

    def test_emergency_stop(self):
        out = verify_recovery_outcome(plan_id="p", expected_probes=["x"], emergency_stop=True)
        self.assertEqual(out["reason"], "emergency_stop")
        self.assertIn("evidence", out)


if __name__ == "__main__":
    unittest.main()
