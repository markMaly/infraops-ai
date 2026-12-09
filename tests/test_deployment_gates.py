"""Unified software-install deployment gates."""
import unittest

from scripts import deployment_gates as gates


class DeploymentGatesTests(unittest.TestCase):
    def test_all_gates_required_for_go(self):
        auth = {
            "authorized": True,
            "scope": "software_install_only",
            "physical_writes": False,
            "authorized_by": "op",
        }
        result = gates.evaluate_software_install_gates(
            signature_ok=True,
            authorization=auth,
            preflight_decision="GO",
            readiness_decision="GO",
        )
        self.assertEqual(result["decision"], "GO")
        self.assertFalse(result["physical_writes_authorized"])

    def test_missing_signature_or_auth_or_readiness_no_go(self):
        auth = {
            "authorized": True,
            "scope": "software_install_only",
            "physical_writes": False,
        }
        bad_sig = gates.evaluate_software_install_gates(
            signature_ok=False,
            authorization=auth,
            preflight_decision="GO",
            readiness_decision="GO",
        )
        self.assertEqual(bad_sig["decision"], "NO_GO")
        self.assertIn("trusted_signature", bad_sig["failed"])
        bad_ready = gates.evaluate_software_install_gates(
            signature_ok=True,
            authorization=auth,
            preflight_decision="GO",
            readiness_decision="NO_GO",
        )
        self.assertEqual(bad_ready["decision"], "NO_GO")
        preflight_only = gates.evaluate_software_install_gates(
            signature_ok=True,
            authorization=auth,
            preflight_decision="GO",
            readiness_decision=None,
        )
        self.assertEqual(preflight_only["decision"], "PREFLIGHT_OK")
        self.assertNotEqual(preflight_only["decision"], "GO")


if __name__ == "__main__":
    unittest.main()
