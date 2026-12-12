import unittest
from unittest.mock import Mock

from resolver.cross_site_dr import CAPABILITY_KEYS, cross_site_dr_enrollment, evaluate_dr_readiness


class DisasterRecoveryVerificationTests(unittest.TestCase):
    def setUp(self):
        self.now = 3000000
        self.plan = cross_site_dr_enrollment([{
            "plan_id": "home-dr", "primary_site": "bernolakovo",
            "secondary_site": "malachov",
            "capabilities": dict.fromkeys(CAPABILITY_KEYS, True),
        }])[0]
        self.capacity = {"secondary_capacity_sufficient": True,
                         "observed": self.now, "site_id": "malachov"}
        self.tests = [
            {"name": name, "isolated": True, "passed": True,
             "observed": self.now, "site_id": "malachov",
             "artifact_id": name, "run_id": "test-run", "sha256": "a" * 64}
            for name in ("config_restore", "database_restore", "manifest_restore",
                         "remote_monitoring", "management_path", "dns_recovery",
                         "control_plane_restore")
        ]

    def evaluate(self, tests, verifier):
        result = evaluate_dr_readiness(self.plan, self.capacity, tests,
                                       self.now, artifact_verifier=verifier)
        self.assertFalse(result["failover_enabled"])
        self.assertEqual(result["authority"], "none")
        return result

    def test_verifier_failure_never_reports_readiness(self):
        result = self.evaluate(self.tests, Mock(side_effect=OSError("unavailable")))
        self.assertFalse(result["ready_for_failover"])
        self.assertTrue(all(not row["verified"] for row in result["tests"]))

    def test_invalid_evidence_never_reaches_verifier(self):
        for changes in ({"site_id": "bernolakovo"}, {"passed": False},
                        {"observed": -1}, {"observed": self.now + 10},
                        {"observed": self.now - 31 * 86400}):
            with self.subTest(changes=changes):
                verifier = Mock(return_value=True)
                result = self.evaluate([{**self.tests[0], **changes}], verifier)
                verifier.assert_not_called()
                self.assertFalse(result["ready_for_failover"])

    def test_complete_verified_evidence_is_planning_only(self):
        self.assertTrue(self.evaluate(self.tests, Mock(return_value=True))["ready_for_failover"])

    def test_invalid_clock_rejected(self):
        for now in (True, -1, float("nan"), float("inf"), "3000000"):
            with self.subTest(now=now), self.assertRaises(ValueError):
                evaluate_dr_readiness(self.plan, self.capacity, self.tests, now)
