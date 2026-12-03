import unittest
from resolver.auto_policy import authorize_auto_write

class AutoPolicyTests(unittest.TestCase):
    def setUp(self):
        self.operation = {"kind": "write", "rollback_tested": True}
        self.checks = dict.fromkeys(("registered", "parameters_valid", "target_authorized",
            "preconditions_passed", "verification_available", "audit_available",
            "deduplication_acquired", "management_access_preserved",
            "attempt_budget_available", "rollback_ready"), True)
        self.checks["emergency_stop"] = False

    def test_safe_with_rollback(self):
        self.assertTrue(authorize_auto_write("safe", self.operation, self.checks)[0])

    def test_full_without_rollback(self):
        self.operation["rollback_tested"] = False
        self.checks["rollback_ready"] = False
        self.assertFalse(authorize_auto_write("safe", self.operation, self.checks)[0])
        self.assertTrue(authorize_auto_write("full", self.operation, self.checks)[0])

    def test_missing_required_gates(self):
        for mode in ("safe", "full"):
            for key in self.checks:
                if mode == "full" and key == "rollback_ready":
                    continue
                with self.subTest(mode=mode, key=key):
                    checks = dict(self.checks)
                    del checks[key]
                    self.assertFalse(authorize_auto_write(mode, self.operation, checks)[0])

    def test_emergency_stop_and_invalid_mode(self):
        self.assertFalse(authorize_auto_write("invalid", self.operation, self.checks)[0])
        self.checks["emergency_stop"] = True
        for mode in ("safe", "full"):
            self.assertFalse(authorize_auto_write(mode, self.operation, self.checks)[0])

if __name__ == "__main__":
    unittest.main()
