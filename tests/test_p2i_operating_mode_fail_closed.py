"""P2-I — permanent regression: unknown/None operating mode must fail closed.

Never silently invent Autonomous (Mode 1). Rejected side branch
``cursor/jarvis-3-p2g-event-driven-8eb7`` @ ``34ebe28`` reintroduced the
legacy else→CANONICAL_OPERATING_MODES[0] path; this suite must stay red
if that regression returns.
"""
from __future__ import annotations

import unittest

from resolver.domain.policies.advisory import evaluate_advisory
from resolver.domain.policies.enforcement import evaluate_and_enforce
from resolver.operating_modes import (
    CANONICAL_OPERATING_MODES,
    operating_mode_name,
    resolve_operating_mode,
)


class OperatingModeFailClosedTests(unittest.TestCase):
    def test_none_resolves_to_monitoring_only_not_autonomous(self):
        row = resolve_operating_mode(mode=None)
        self.assertEqual(row["name"], "Monitoring Only")
        self.assertIs(row["mutations"], False)
        self.assertEqual(row["id"], "mode3")
        self.assertNotEqual(row["name"], "Autonomous")
        self.assertNotEqual(row["id"], CANONICAL_OPERATING_MODES[0]["id"])

    def test_empty_and_unknown_strings_fail_closed(self):
        cases = (None, "", "   ", "nope", "unknown", "ModeX", 99)
        for raw in cases:
            with self.subTest(raw=raw):
                probe = None if raw is None or (isinstance(raw, str) and not raw.strip()) else raw
                self.assertIsNone(operating_mode_name(probe))
                row = resolve_operating_mode(mode=probe)
                self.assertEqual(row["name"], "Monitoring Only")
                self.assertIs(row["mutations"], False)
                self.assertNotEqual(row["name"], "Autonomous")

    def test_explicit_autonomous_still_works(self):
        row = resolve_operating_mode(mode="autonomous")
        self.assertEqual(row["name"], "Autonomous")
        self.assertIs(row["mutations"], True)

    def test_explicit_flags_still_select_modes(self):
        auto = resolve_operating_mode(mutations=True, rollback_on_failure=True)
        self.assertEqual(auto["name"], "Autonomous")
        plain = resolve_operating_mode(mutations=True, rollback_on_failure=False)
        self.assertEqual(plain["name"], "Automatic")
        mon = resolve_operating_mode(mutations=False)
        self.assertEqual(mon["name"], "Monitoring Only")

    def test_advisory_recommend_recovery_halts_when_mode_none(self):
        decision = evaluate_advisory(
            {
                "operating_mode": None,
                "recommend_recovery": True,
                "emergency_stop": False,
                "unified_stop_active": False,
                "physical_writes_requested": False,
            }
        )
        self.assertFalse(decision.allow_recommendation)
        self.assertFalse(decision.allow_physical)
        self.assertEqual(decision.mode_name, "Monitoring Only")
        self.assertIs(decision.mode_mutations, False)

    def test_enforcement_mutate_blocked_when_mode_none(self):
        decision = evaluate_and_enforce(
            {
                "intent": "mutate",
                "operating_mode": None,
                "emergency_stop": False,
                "unified_stop_active": False,
                "freeze_intact": True,
                "physical_writes_requested": False,
                "evidence_age_seconds": 0.0,
                "budget_remaining": 1.0,
                "in_maintenance_window": True,
                "device_authorized": True,
                "action_authorized": True,
                "blast_radius_ok": True,
                "enrollment_ok": True,
                "fencing_ok": True,
                "path_kind": "primary",
            }
        )
        self.assertFalse(decision.allow)
        self.assertEqual(decision.halt_reason, "shadow_blocks_mutation")
        self.assertFalse(decision.allow_physical)


if __name__ == "__main__":
    unittest.main()
