"""JARVIS 3.0 P2-B — domain advisory policy façade."""
from __future__ import annotations

import unittest

from resolver.application.use_cases.cascade_protection import cascade_protection_precheck
from resolver.application.use_cases.hybrid_ai_optimization import hybrid_ai_optimization
from resolver.domain.policies import DecisionContext, evaluate_advisory
from resolver.domain.policies.freeze import FreezePolicy


class AdvisoryPolicyTests(unittest.TestCase):
    def test_stop_halts_recommendation(self):
        d = evaluate_advisory(
            DecisionContext(emergency_stop=True, recommend_recovery=True)
        )
        self.assertFalse(d.allow_recommendation)
        self.assertFalse(d.allow_physical)
        self.assertEqual(d.halt_reason, "emergency_stop")
        self.assertEqual(d.authority, "none")

    def test_shadow_mode_blocks_recovery_recommendation(self):
        d = evaluate_advisory(
            DecisionContext(operating_mode="shadow", recommend_recovery=True)
        )
        self.assertFalse(d.allow_recommendation)
        self.assertFalse(d.allow_physical)
        self.assertEqual(d.halt_reason, "shadow_blocks_physical")

    def test_shadow_allows_non_recovery_advisory(self):
        d = evaluate_advisory(
            DecisionContext(operating_mode="shadow", recommend_recovery=False)
        )
        self.assertTrue(d.allow_recommendation)
        self.assertFalse(d.allow_physical)

    def test_physical_writes_always_forbidden_here(self):
        d = evaluate_advisory(
            DecisionContext(
                operating_mode="autonomous",
                physical_writes_requested=True,
                recommend_recovery=True,
            )
        )
        self.assertFalse(d.allow_physical)
        self.assertEqual(d.halt_reason, "physical_writes_forbidden")

    def test_freeze_compromised(self):
        bad = FreezePolicy(allow_physical_writes=True)
        d = evaluate_advisory(DecisionContext(freeze_policy=bad, recommend_recovery=True))
        self.assertFalse(d.allow_recommendation)
        self.assertEqual(d.halt_reason, "freeze_compromised")

    def test_enrollment_fencing_fail_closed(self):
        # Mode must allow mutations so enrollment/fencing gates are reachable
        # (unset/None resolves to Monitoring Only → shadow_blocks_physical first).
        self.assertEqual(
            evaluate_advisory(
                DecisionContext(
                    operating_mode="autonomous",
                    enrollment_ok=False,
                    recommend_recovery=True,
                )
            ).halt_reason,
            "enrollment_denied",
        )
        self.assertEqual(
            evaluate_advisory(
                DecisionContext(
                    operating_mode="autonomous",
                    fencing_ok=False,
                    recommend_recovery=True,
                )
            ).halt_reason,
            "fencing_denied",
        )

    def test_cascade_wires_policy_on_stop(self):
        out = cascade_protection_precheck(emergency_stop=True)
        self.assertTrue(out["blocked"])
        codes = {b["code"] for b in out["blocks"]}
        self.assertIn("emergency_stop", codes)
        self.assertIs(out["execution_authorization"], False)
        self.assertIsInstance(out.get("policy"), dict)
        self.assertIs(out["policy"]["allow_physical"], False)

    def test_hybrid_stop_uses_policy(self):
        out = hybrid_ai_optimization(emergency_stop=True)
        self.assertIs(out["ok"], False)
        self.assertEqual(out["reason"], "emergency_stop")
        self.assertIs(out["physical_writes"], False)


if __name__ == "__main__":
    unittest.main()
