from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from scripts import m610_deployment_readiness as readiness


class DeploymentReadinessTests(unittest.TestCase):
    sha = "a" * 40

    def host(self):
        return {
            "architecture": "x86_64",
            "cpu_count": 4,
            "memory_total_bytes": 16 * 1024 * readiness.MIB,
            "memory_available_bytes": 8 * 1024 * readiness.MIB,
            "python_version": "3.12.3",
            "system": "Linux",
            "release": "6.8.0-generic",
        }

    def api(self, root):
        api = Mock()
        api.load_config.return_value = {"backup_root": str(root), "database_paths": []}
        api.make_plan.return_value = {"commit": self.sha, "current": "2.35", "target": "2.37", "pending": True}
        api.database_preflight.return_value = [{"estimated_bytes": 4096}]
        api.validate_executor_ledgers.return_value = [{"estimated_bytes": 2048}]
        return api

    def test_healthy_diagnostics_without_auth_remain_no_go(self):
        with tempfile.TemporaryDirectory() as folder:
            api = self.api(folder)
            with patch.object(readiness.shutil, "disk_usage", return_value=Mock(free=10 * 1024 * readiness.MIB)), patch.object(
                readiness, "_unresolved_claims", return_value=0
            ), patch.object(
                readiness, "_emergency_stop_readable", return_value={"emergency_stop": False}
            ):
                result = readiness.readiness(".", Path("config.json"), self.sha, api=api, host=self.host)
            self.assertEqual(result["diagnostic_status"], "PASS")
            self.assertFalse(result["release_authorized"])
            self.assertEqual(result["decision"], "NO_GO")
            self.assertEqual(result["checks"]["release_authorization"]["status"], "NOT_VERIFIED")
            self.assertEqual(result["checks"]["trusted_signature"]["status"], "NOT_VERIFIED")
            api.observe_quiescence.assert_called_once_with(api.load_config.return_value, stopped=False)
            api.install.assert_not_called()
            api.lifecycle.assert_not_called()

    def test_go_when_authorization_and_signature_verified(self):
        with tempfile.TemporaryDirectory() as folder:
            api = self.api(folder)
            auth = Path(folder) / "auth.json"
            auth.write_text(
                '{"schema":1,"authorized_commit":"%s","authorized_by":"op","authorized_at":1,"scope":"software_install_only","physical_writes":false}'
                % self.sha,
                encoding="utf-8",
            )
            with patch.object(readiness.shutil, "disk_usage", return_value=Mock(free=10 * 1024 * readiness.MIB)), patch.object(
                readiness, "_unresolved_claims", return_value=0
            ), patch.object(
                readiness, "_emergency_stop_readable", return_value={"emergency_stop": False}
            ), patch.object(
                readiness.release_authorization, "verify_candidate_authorized",
                return_value={
                    "authorized": True,
                    "scope": "software_install_only",
                    "physical_writes": False,
                    "authorized_by": "op",
                },
            ):
                result = readiness.readiness(
                    ".",
                    Path("config.json"),
                    self.sha,
                    api=api,
                    host=self.host,
                    authorization_path=auth,
                    verify_signature=lambda _c: True,
                )
            self.assertTrue(result["release_authorized"])
            self.assertEqual(result["decision"], "GO")
            self.assertFalse(result["physical_writes_authorized"])
            self.assertEqual(result["checks"]["trusted_signature"]["status"], "PASS")
            self.assertEqual(result["checks"]["release_authorization"]["status"], "PASS")
            self.assertEqual(result["checks"]["v237_safety_ledgers"]["status"], "PASS")

    def test_false_signature_never_passes(self):
        with tempfile.TemporaryDirectory() as folder:
            api = self.api(folder)
            with patch.object(readiness.shutil, "disk_usage", return_value=Mock(free=10 * 1024 * readiness.MIB)), patch.object(
                readiness, "_unresolved_claims", return_value=0
            ), patch.object(
                readiness, "_emergency_stop_readable", return_value={"emergency_stop": False}
            ):
                result = readiness.readiness(
                    ".",
                    Path("config.json"),
                    self.sha,
                    api=api,
                    host=self.host,
                    verify_signature=lambda _c: False,
                )
            self.assertEqual(result["checks"]["trusted_signature"]["status"], "FAIL")
            self.assertEqual(result["decision"], "NO_GO")
            self.assertIn("trusted_signature", result.get("failed_mandatory") or [])

    def test_missing_v237_ledger_is_no_go(self):
        with tempfile.TemporaryDirectory() as folder:
            api = self.api(folder)

            def missing_ledger(config, require_v237_ledgers=False):
                if require_v237_ledgers:
                    raise ValueError("missing_v237_safety_ledger:recovery_execution_claims")
                return 0

            with patch.object(readiness.shutil, "disk_usage", return_value=Mock(free=10 * 1024 * readiness.MIB)), patch.object(
                readiness, "_unresolved_claims", side_effect=missing_ledger
            ), patch.object(
                readiness, "_emergency_stop_readable", return_value={"emergency_stop": False}
            ):
                result = readiness.readiness(
                    ".",
                    Path("config.json"),
                    self.sha,
                    api=api,
                    host=self.host,
                )
            self.assertEqual(result["checks"]["v237_safety_ledgers"]["status"], "FAIL")
            self.assertEqual(result["decision"], "NO_GO")

    def test_invalid_configuration_skips_dependent_checks(self):
        api = self.api("/tmp")
        api.load_config.side_effect = ValueError("private config detail")
        result = readiness.readiness(".", Path("config.json"), self.sha, api=api, host=self.host)
        self.assertEqual(result["diagnostic_status"], "FAIL")
        self.assertEqual(result["checks"]["upgrade_plan"]["status"], "NOT_RUN")
        self.assertNotIn("private config detail", str(result))
        api.make_plan.assert_not_called()

    def test_low_disk_and_pending_deployment(self):
        with tempfile.TemporaryDirectory() as folder:
            api = self.api(folder)
            api.require_no_pending.side_effect = RuntimeError("pending")
            with patch.object(readiness.shutil, "disk_usage", return_value=Mock(free=1)), patch.object(
                readiness, "_unresolved_claims", return_value=0
            ), patch.object(
                readiness, "_emergency_stop_readable", return_value={"emergency_stop": False}
            ):
                result = readiness.readiness(".", Path("config.json"), self.sha, api=api, host=self.host)
            self.assertEqual(result["diagnostic_status"], "FAIL")
            self.assertEqual(result["checks"]["pending_marker"]["status"], "FAIL")
            self.assertEqual(result["checks"]["backup_capacity_lower_bound"]["status"], "FAIL")

    def test_wrong_candidate_and_low_memory(self):
        api = self.api("/tmp")
        api.make_plan.return_value = {"commit": "b" * 40}
        with patch.object(readiness.shutil, "disk_usage", return_value=Mock(free=10 * 1024 * readiness.MIB)):
            result = readiness.readiness(
                ".",
                Path("config.json"),
                self.sha,
                api=api,
                host=lambda: {**self.host(), "memory_available_bytes": 1},
            )
        self.assertEqual(result["checks"]["host_capacity"]["status"], "FAIL")
        self.assertEqual(result["checks"]["upgrade_plan"]["status"], "FAIL")
        self.assertEqual(result["diagnostic_status"], "FAIL")

    def test_invalid_sha(self):
        with self.assertRaises(ValueError):
            readiness.readiness(".", Path("config.json"), "main")


if __name__ == "__main__":
    unittest.main()
