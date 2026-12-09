"""Unified software-install deployment gates."""
import tempfile
import unittest
from pathlib import Path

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

    def test_relative_signers_path_rejected(self):
        with self.assertRaises(ValueError):
            gates.verify_signers_file(Path("allowed_signers"))

    def test_absolute_signers_file_accepted(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "allowed_signers"
            path.write_text("signer\n", encoding="utf-8")
            # verify_signers_file requires absolute path
            resolved = path.resolve()
            self.assertEqual(gates.verify_signers_file(resolved), resolved)


if __name__ == "__main__":
    unittest.main()
