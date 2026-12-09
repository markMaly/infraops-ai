"""Unified software-install deployment gates + trusted signers validation."""
import os
import stat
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

    def test_trusted_signers_file_accepted(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            os.chmod(base, 0o700)
            path = (base / "allowed_signers").resolve()
            path.write_text("signer\n", encoding="utf-8")
            os.chmod(path, 0o600)
            self.assertEqual(gates.verify_signers_file(path), path)

    def test_signers_rejects_symlink_hardlink_world_writable_and_missing(self):
        with tempfile.TemporaryDirectory() as folder:
            base = Path(folder)
            os.chmod(base, 0o700)
            real = base / "allowed_signers"
            real.write_text("signer\n", encoding="utf-8")
            os.chmod(real, 0o600)
            link = (base / "link_signers").resolve()
            # Create absolute symlink path as the argument under test.
            (base / "link_signers").symlink_to(real)
            with self.assertRaisesRegex(ValueError, "signers_symlink_forbidden"):
                gates.verify_signers_file(base / "link_signers")

            hard = base / "hard_signers"
            os.link(real, hard)
            with self.assertRaisesRegex(ValueError, "signers_hardlink_forbidden"):
                gates.verify_signers_file(hard.resolve())

            open_file = base / "open_signers"
            open_file.write_text("signer\n", encoding="utf-8")
            os.chmod(open_file, 0o666)
            with self.assertRaisesRegex(ValueError, "signers_writable_by_others"):
                gates.verify_signers_file(open_file.resolve())

            missing = (base / "missing_signers").resolve()
            with self.assertRaisesRegex(ValueError, "signers_file_required"):
                gates.verify_signers_file(missing)

            empty = base / "empty_signers"
            empty.write_text("", encoding="utf-8")
            os.chmod(empty, 0o600)
            with self.assertRaisesRegex(ValueError, "signers_invalid_size"):
                gates.verify_signers_file(empty.resolve())


if __name__ == "__main__":
    unittest.main()
