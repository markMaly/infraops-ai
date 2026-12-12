from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock, patch
from scripts import m610_deployment_readiness as readiness


UBUNTU_OS_RELEASE = {
    "ID": "ubuntu",
    "VERSION_ID": "24.04",
    "PRETTY_NAME": "Ubuntu 24.04.5 LTS",
}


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

    def platform_kwargs(self):
        return {
            "os_release_reader": lambda: dict(UBUNTU_OS_RELEASE),
            "systemd_probe": lambda: True,
        }

    def api(self, root):
        api = Mock()
        api.load_config.return_value = {"backup_root": str(root), "database_paths": []}
        api.make_plan.return_value = {
            "commit": self.sha,
            "current": "2.35",
            "target": "2.37",
            "pending": True,
            "route": [{"version": "2.36"}, {"version": "2.37"}],
        }
        api.database_preflight.return_value = [{"estimated_bytes": 4096}]
        api.validate_executor_ledgers.return_value = [{"estimated_bytes": 2048}]
        api.validate_database_paths.return_value = []
        return api

    def _schema_ok(self, **kwargs):
        return {
            "decision": "GO",
            "authorized_migration": True,
            "installed_application_version": kwargs.get("installed_version"),
            "candidate_application_version": kwargs.get("candidate_version"),
            "databases": [],
        }

    def _run(self, api, **kwargs):
        opts = {"api": api, "host": self.host, **self.platform_kwargs(), **kwargs}
        return readiness.readiness(".", Path("config.json"), self.sha, **opts)

    def test_healthy_diagnostics_without_auth_remain_no_go(self):
        with tempfile.TemporaryDirectory() as folder:
            api = self.api(folder)
            with patch.object(readiness.shutil, "disk_usage", return_value=Mock(free=10 * 1024 * readiness.MIB)), patch.object(
                readiness, "_unresolved_claims", return_value=0
            ), patch.object(
                readiness, "_emergency_stop_readable", return_value={"emergency_stop": False}
            ), patch.object(
                readiness.schema_admit, "admit_upgrade_schema", side_effect=self._schema_ok
            ), patch.object(
                readiness.deploy, "validate_database_paths", return_value=[]
            ):
                result = self._run(api)
            self.assertEqual(result["diagnostic_status"], "PASS")
            self.assertFalse(result["release_authorized"])
            self.assertEqual(result["decision"], "NO_GO")
            self.assertEqual(result["checks"]["release_authorization"]["status"], "NOT_VERIFIED")
            self.assertEqual(result["checks"]["trusted_signature"]["status"], "NOT_VERIFIED")
            self.assertEqual(result["checks"]["schema_migration_admission"]["status"], "PASS")
            self.assertEqual(result["checks"]["os_compatibility"]["status"], "PASS")
            self.assertEqual(result["platform"]["distribution"], "ubuntu")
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
            ), patch.object(
                readiness.schema_admit, "admit_upgrade_schema", side_effect=self._schema_ok
            ), patch.object(
                readiness.deploy, "validate_database_paths", return_value=[]
            ):
                result = self._run(
                    api,
                    authorization_path=auth,
                    verify_signature=lambda _c: True,
                )
            self.assertTrue(result["release_authorized"])
            self.assertEqual(result["decision"], "GO")
            self.assertFalse(result["physical_writes_authorized"])
            self.assertEqual(result["checks"]["trusted_signature"]["status"], "PASS")
            self.assertEqual(result["checks"]["release_authorization"]["status"], "PASS")
            self.assertEqual(result["checks"]["schema_migration_admission"]["status"], "PASS")

    def test_false_signature_never_passes(self):
        with tempfile.TemporaryDirectory() as folder:
            api = self.api(folder)
            with patch.object(readiness.shutil, "disk_usage", return_value=Mock(free=10 * 1024 * readiness.MIB)), patch.object(
                readiness, "_unresolved_claims", return_value=0
            ), patch.object(
                readiness, "_emergency_stop_readable", return_value={"emergency_stop": False}
            ), patch.object(
                readiness.schema_admit, "admit_upgrade_schema", side_effect=self._schema_ok
            ), patch.object(
                readiness.deploy, "validate_database_paths", return_value=[]
            ):
                result = self._run(api, verify_signature=lambda _c: False)
            self.assertEqual(result["checks"]["trusted_signature"]["status"], "FAIL")
            self.assertEqual(result["decision"], "NO_GO")
            self.assertIn("trusted_signature", result.get("failed_mandatory") or [])

    def test_older_schema_missing_v237_ledgers_can_admit_migration(self):
        """PR11-AUD-001: pre-2.37 DB missing claim ledgers must not deadlock upgrade."""
        with tempfile.TemporaryDirectory() as folder:
            api = self.api(folder)
            with patch.object(readiness.shutil, "disk_usage", return_value=Mock(free=10 * 1024 * readiness.MIB)), patch.object(
                readiness, "_unresolved_claims", return_value=0
            ), patch.object(
                readiness, "_emergency_stop_readable", return_value={"emergency_stop": True}
            ), patch.object(
                readiness.schema_admit,
                "admit_upgrade_schema",
                return_value={
                    "decision": "GO",
                    "authorized_migration": True,
                    "databases": [{"status": "migration_verified"}],
                },
            ), patch.object(
                readiness.deploy, "validate_database_paths", return_value=[]
            ):
                result = self._run(api)
            self.assertEqual(result["checks"]["schema_migration_admission"]["status"], "PASS")
            self.assertTrue(result["schema_admission"]["authorized_migration"])

    def test_already_v237_missing_ledger_is_no_go(self):
        with tempfile.TemporaryDirectory() as folder:
            api = self.api(folder)
            api.make_plan.return_value = {
                "commit": self.sha,
                "current": "2.37",
                "target": "2.37",
                "pending": False,
                "route": [],
            }
            with patch.object(readiness.shutil, "disk_usage", return_value=Mock(free=10 * 1024 * readiness.MIB)), patch.object(
                readiness, "_unresolved_claims", return_value=0
            ), patch.object(
                readiness, "_emergency_stop_readable", return_value={"emergency_stop": False}
            ), patch.object(
                readiness.schema_admit,
                "admit_upgrade_schema",
                side_effect=ValueError("missing_v237_safety_ledger:recovery_execution_claims"),
            ), patch.object(
                readiness.deploy, "validate_database_paths", return_value=[]
            ):
                result = self._run(api)
            self.assertEqual(result["checks"]["schema_migration_admission"]["status"], "FAIL")
            self.assertEqual(result["decision"], "NO_GO")

    def test_invalid_configuration_skips_dependent_checks(self):
        api = self.api("/tmp")
        api.load_config.side_effect = ValueError("private config detail")
        result = self._run(api)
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
                result = self._run(api)
            self.assertEqual(result["diagnostic_status"], "FAIL")
            self.assertEqual(result["checks"]["pending_marker"]["status"], "FAIL")
            self.assertEqual(result["checks"]["backup_capacity_lower_bound"]["status"], "FAIL")

    def test_wrong_candidate_and_low_memory(self):
        api = self.api("/tmp")
        api.make_plan.return_value = {"commit": "b" * 40}
        with patch.object(readiness.shutil, "disk_usage", return_value=Mock(free=10 * 1024 * readiness.MIB)):
            result = self._run(api, host=lambda: {**self.host(), "memory_available_bytes": 1})
        self.assertEqual(result["checks"]["host_capacity"]["status"], "FAIL")
        self.assertEqual(result["checks"]["upgrade_plan"]["status"], "FAIL")
        self.assertEqual(result["diagnostic_status"], "FAIL")

    def test_empty_system_is_not_compatible(self):
        api = self.api("/tmp")
        result = self._run(api, host=lambda: {**self.host(), "system": ""})
        self.assertEqual(result["checks"]["host_capacity"]["status"], "FAIL")
        self.assertEqual(result["decision"], "NO_GO")

    def test_old_kernel_fails_os_compatibility(self):
        with tempfile.TemporaryDirectory() as folder:
            api = self.api(folder)
            with patch.object(readiness.shutil, "disk_usage", return_value=Mock(free=10 * 1024 * readiness.MIB)), patch.object(
                readiness, "_unresolved_claims", return_value=0
            ), patch.object(
                readiness, "_emergency_stop_readable", return_value={"emergency_stop": False}
            ), patch.object(
                readiness.schema_admit, "admit_upgrade_schema", side_effect=self._schema_ok
            ), patch.object(
                readiness.deploy, "validate_database_paths", return_value=[]
            ):
                result = self._run(api, host=lambda: {**self.host(), "release": "5.15.0-generic"})
        self.assertEqual(result["checks"]["os_compatibility"]["status"], "FAIL")
        self.assertEqual(result["decision"], "NO_GO")
        self.assertIn("os_compatibility", result.get("failed_mandatory") or [])

    def test_non_ubuntu_distribution_fails(self):
        api = self.api("/tmp")
        result = self._run(
            api,
            os_release_reader=lambda: {"ID": "debian", "VERSION_ID": "12", "PRETTY_NAME": "Debian"},
        )
        self.assertEqual(result["checks"]["os_compatibility"]["status"], "FAIL")
        self.assertIn("distribution_not_ubuntu", result["checks"]["os_compatibility"].get("error", ""))

    def test_ubuntu_2204_fails(self):
        api = self.api("/tmp")
        result = self._run(
            api,
            os_release_reader=lambda: {"ID": "ubuntu", "VERSION_ID": "22.04", "PRETTY_NAME": "Ubuntu 22.04"},
        )
        self.assertEqual(result["checks"]["os_compatibility"]["status"], "FAIL")
        self.assertIn("ubuntu_version_unsupported", result["checks"]["os_compatibility"].get("error", ""))

    def test_missing_systemd_fails(self):
        api = self.api("/tmp")
        result = self._run(api, systemd_probe=lambda: False)
        self.assertEqual(result["checks"]["os_compatibility"]["status"], "FAIL")
        self.assertIn("systemd_required", result["checks"]["os_compatibility"].get("error", ""))

    def test_parse_os_release_rejects_garbage(self):
        with self.assertRaises(ValueError):
            readiness.parse_os_release("")
        with self.assertRaises(ValueError):
            readiness.parse_os_release("NAME=Ubuntu\n")
        parsed = readiness.parse_os_release('ID=ubuntu\nVERSION_ID="24.04"\n')
        self.assertEqual(parsed["ID"], "ubuntu")
        self.assertEqual(parsed["VERSION_ID"], "24.04")

    def test_python_310_fails(self):
        with tempfile.TemporaryDirectory() as folder:
            api = self.api(folder)
            with patch.object(readiness.shutil, "disk_usage", return_value=Mock(free=10 * 1024 * readiness.MIB)), patch.object(
                readiness, "_unresolved_claims", return_value=0
            ), patch.object(
                readiness, "_emergency_stop_readable", return_value={"emergency_stop": False}
            ), patch.object(
                readiness.schema_admit, "admit_upgrade_schema", side_effect=self._schema_ok
            ), patch.object(
                readiness.deploy, "validate_database_paths", return_value=[]
            ):
                result = self._run(api, host=lambda: {**self.host(), "python_version": "3.10.12"})
        self.assertEqual(result["checks"]["python_version"]["status"], "FAIL")
        self.assertIn("python_version", result.get("failed_mandatory") or [])

    def test_invalid_sha(self):
        with self.assertRaises(ValueError):
            readiness.readiness(
                ".",
                Path("config.json"),
                "main",
                **self.platform_kwargs(),
            )


if __name__ == "__main__":
    unittest.main()
