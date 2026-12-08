"""Emergency Stop must block actual executor entrypoints before external writes."""
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import Mock, patch

from cryptography.fernet import Fernet


class EmergencyStopExecutorIntegrationTests(unittest.TestCase):
    def _rollback_key(self, root):
        key = Path(root) / "rollback.key"
        key.write_bytes(Fernet.generate_key())
        try:
            key.chmod(0o600)
        except OSError:
            pass
        return key

    def test_systemd_service_start_stop_blocks_ssh(self):
        import resolver.full_auto_service as mod

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as root:
            self._rollback_key(root)
            config = {
                "type": "ssh",
                "allow_auto_start": True,
                "independent_health_enrolled": True,
                "management_independent": True,
            }
            before = {"ActiveState": "failed", "InvocationID": "old"}
            state = Mock(return_value=before)
            ssh = Mock(return_value=(0, ""))
            stop = Mock(return_value=True)
            for key, value in {
                "BASE": Path(root),
                "LOCK": threading.RLock(),
                "enrolled_devices": lambda: {"dns1": config},
                "enrolled_unit": lambda c: "dns.service",
                "enrolled_service_state": state,
                "enrolled_ssh": ssh,
                "save": Mock(),
                "record": Mock(),
                "executor_dispatch_fence": lambda *args: True,
                "executor_stop_active": stop,
            }.items():
                p = patch.object(mod, key, value, create=True)
                p.start()
                self.addCleanup(p.stop)
            with patch.dict("os.environ", {"INFRAOPS_EXECUTOR_FULL_AUTO_SERVICE": "1"}):
                q = {
                    "_ui": "full_auto_service_start",
                    "device": "dns1",
                    "dispatch_id": "a" * 64,
                    "expected_unit": "dns.service",
                }
                self.assertEqual(mod.full_auto_service_dispatch(q)["status"], "blocked")
            ssh.assert_not_called()

    def test_docker_start_stop_blocks_transport(self):
        import resolver.full_auto_docker as mod

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as root:
            self._rollback_key(root)
            before = {"service": "loki", "id": "a" * 64, "running": False, "status": "exited"}
            start = Mock()
            for key, value in {
                "BASE": Path(root),
                "LOCK": threading.RLock(),
                "monitoring_container": Mock(return_value=before),
                "docker_alloy": start,
                "save": Mock(),
                "record": Mock(),
                "executor_dispatch_fence": lambda *args: True,
                "executor_stop_active": lambda: True,
            }.items():
                p = patch.object(mod, key, value, create=True)
                p.start()
                self.addCleanup(p.stop)
            with patch.dict(
                "os.environ",
                {
                    "INFRAOPS_EXECUTOR_FULL_AUTO_DOCKER": "1",
                    "INFRAOPS_EXECUTOR_DOCKER_SERVICES": "loki",
                    "INFRAOPS_REQUIRE_DEVICE_FENCING": "0",
                },
            ):
                q = {
                    "_ui": "full_auto_docker_start",
                    "service": "loki",
                    "dispatch_id": "b" * 64,
                    "expected_id": "a" * 64,
                }
                self.assertEqual(mod.full_auto_docker_dispatch(q)["status"], "blocked")
            start.assert_not_called()

    def test_production_service_write_stop_before_ssh(self):
        from resolver import production_device_adapters as pda

        ssh = Mock(return_value=(0, "applied"))
        config = {"device_fencing": "host-helper-v1", "management_independent": True}
        before = {"ActiveState": "inactive", "InvocationID": "inv-1"}
        with patch.object(pda, "production_dispatch_token", return_value=7), patch.object(
            pda, "executor_stop_active", return_value=True
        ):
            self.assertFalse(
                pda.production_service_write(config, "nuc", "app.service", "start", "a" * 64, before, ssh)
            )
        ssh.assert_not_called()

    def test_production_docker_write_stop_before_subprocess(self):
        from resolver import production_device_adapters as pda

        with patch.object(pda, "production_dispatch_token", return_value=3), patch.object(
            pda, "executor_stop_active", return_value=True
        ), patch.object(pda.subprocess, "run") as run:
            self.assertFalse(pda.production_docker_write("loki", "a" * 64, "b" * 64))
            run.assert_not_called()

    def test_routeros_access_stop_blocks_before_cli(self):
        import resolver.routeros_access_repair as mod

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as root:
            self._rollback_key(root)
            run = Mock()
            for key, value in {
                "BASE": Path(root),
                "LOCK": threading.RLock(),
                "executor_stop_active": lambda: True,
                "executor_dispatch_fence": lambda *a: True,
                "routeros_cli_run": run,
                "save": Mock(),
                "record": Mock(),
            }.items():
                p = patch.object(mod, key, value, create=True)
                p.start()
                self.addCleanup(p.stop)
            with patch.dict("os.environ", {"INFRAOPS_EXECUTOR_ACCESS_REPAIR": "1"}):
                q = {
                    "_ui": "full_auto_access_enable",
                    "device": "sw1",
                    "interface": "ether8",
                    "dispatch_id": "a" * 64,
                }
                self.assertEqual(mod.routeros_access_repair_dispatch(q)["status"], "blocked")
            run.assert_not_called()

    def test_dns_operator_release_blocks_on_stop(self):
        from resolver.dns_operator_release import operator_release_dns_quarantine

        result = operator_release_dns_quarantine(
            database=":memory:",
            role="dns1",
            dispatch="a" * 64,
            operator="admin",
            evidence="INFRA-1",
            reason="verified_consistent_unauthenticated",
            quiescent=lambda: True,
            stopped=lambda: False,
        )
        self.assertEqual(result, "blocked")


if __name__ == "__main__":
    unittest.main()
