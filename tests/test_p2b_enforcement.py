"""P2-B — centralized evaluate+enforce (fail closed, bypass blocked)."""
from __future__ import annotations

import unittest

from resolver.domain.policies.enforcement import evaluate_and_enforce
from resolver.auto_policy import authorize_auto_write


def _mutate_ok(**overrides):
    base = {
        "intent": "mutate",
        "emergency_stop": False,
        "unified_stop_active": False,
        "freeze_intact": True,
        "physical_writes_requested": False,
        "evidence_age_seconds": 1.0,
        "budget_remaining": 1.0,
        "in_maintenance_window": True,
        "device_authorized": True,
        "action_authorized": True,
        "blast_radius_ok": True,
        "enrollment_ok": True,
        "fencing_ok": True,
        "path_kind": "primary",
        "operating_mode": "full",
    }
    base.update(overrides)
    return evaluate_and_enforce(base)


class EnforcementTests(unittest.TestCase):
    def test_unknown_intent_fail_closed(self):
        d = evaluate_and_enforce({"intent": "teleport"})
        self.assertFalse(d.allow)
        self.assertEqual(d.halt_reason, "unknown_intent")

    def test_stop_unknown_blocks_mutation(self):
        d = _mutate_ok(emergency_stop=None)
        self.assertFalse(d.allow)
        self.assertEqual(d.halt_reason, "emergency_stop")

    def test_legacy_bypass_blocked(self):
        d = _mutate_ok(path_kind="legacy")
        self.assertFalse(d.allow)
        self.assertEqual(d.halt_reason, "bypass_blocked")

    def test_worker_adapter_retry_blocked(self):
        for path in ("worker", "adapter", "retry", "recovery"):
            d = _mutate_ok(path_kind=path)
            self.assertFalse(d.allow, path)
            self.assertEqual(d.halt_reason, "bypass_blocked", path)

    def test_stale_evidence(self):
        d = _mutate_ok(evidence_age_seconds=9999, max_evidence_age_seconds=60)
        self.assertFalse(d.allow)
        self.assertEqual(d.halt_reason, "stale_evidence")

    def test_approval_expiry(self):
        d = _mutate_ok(approval_required=True, approval_present=True, approval_expired=True)
        self.assertFalse(d.allow)
        self.assertEqual(d.halt_reason, "approval_expired")

    def test_budget_and_blast_radius(self):
        self.assertEqual(_mutate_ok(budget_remaining=0).halt_reason, "budget_exhausted")
        self.assertEqual(_mutate_ok(blast_radius_ok=False).halt_reason, "blast_radius_exceeded")

    def test_physical_writes_forbidden(self):
        d = _mutate_ok(physical_writes_requested=True)
        self.assertFalse(d.allow)
        self.assertEqual(d.halt_reason, "physical_writes_forbidden")
        self.assertFalse(d.allow_physical)

    def test_mutation_allow_still_requires_admission(self):
        d = _mutate_ok()
        self.assertTrue(d.allow)
        self.assertTrue(d.requires_admission)
        self.assertFalse(d.allow_physical)
        self.assertEqual(d.authority, "none")

    def test_recommend_recovery_uses_advisory(self):
        d = evaluate_and_enforce(
            {
                "intent": "recommend_recovery",
                "emergency_stop": True,
                "unified_stop_active": False,
                "operating_mode": "shadow",
            }
        )
        self.assertFalse(d.allow)
        self.assertEqual(d.halt_reason, "emergency_stop")

    def test_auto_policy_wires_enforcement(self):
        checks = {
            "registered": True,
            "parameters_valid": True,
            "target_authorized": True,
            "preconditions_passed": True,
            "verification_available": True,
            "audit_available": True,
            "deduplication_acquired": True,
            "management_access_preserved": True,
            "attempt_budget_available": True,
            "emergency_stop": False,
            "rollback_ready": True,
            "evidence_age_seconds": 1.0,
        }
        op = {"kind": "write", "rollback_tested": True}
        ok, reason = authorize_auto_write("safe", op, checks)
        self.assertTrue(ok, reason)
        bad = dict(checks)
        bad["emergency_stop"] = True
        ok2, _ = authorize_auto_write("safe", op, bad)
        self.assertFalse(ok2)


if __name__ == "__main__":
    unittest.main()
