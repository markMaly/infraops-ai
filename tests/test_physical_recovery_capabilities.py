"""Physical recovery capability contracts stay fail-closed (no auto-recovery GO)."""
import unittest

from resolver.production_device_adapters import (
    PHYSICAL_RECOVERY_CONTRACTS,
    physical_recovery_capabilities,
)
from resolver.rollback_engine import PRODUCTION_ROLLBACK_ADAPTERS
from resolver.multi_step_repair import PRODUCTION_MULTI_STEP_PLANS


class PhysicalRecoveryCapabilityTests(unittest.TestCase):
    def test_capabilities_never_authorize_automatic_replay(self):
        caps = physical_recovery_capabilities()
        self.assertTrue(caps)
        for kind, row in caps.items():
            self.assertIn(kind, PHYSICAL_RECOVERY_CONTRACTS)
            self.assertFalse(row["automatic_replay"])
            self.assertEqual(row["authority"], "none")
            self.assertFalse(row["safe_multi_step_eligible"])
            self.assertTrue(row["requires_live_acceptance"])
            self.assertFalse(row["rollback"])

    def test_production_registries_remain_empty(self):
        self.assertEqual(PRODUCTION_ROLLBACK_ADAPTERS, {})
        self.assertEqual(PRODUCTION_MULTI_STEP_PLANS, {})


if __name__ == "__main__":
    unittest.main()
