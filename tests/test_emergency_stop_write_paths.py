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

    def test_dns_operator_release_blocks_when_not_quiescent_stopped(self):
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

    def test_maintenance_write_stop_blocks_ssh(self):
        from resolver import production_device_adapters as pda

        ssh = Mock(return_value=(0, "applied"))
        with patch.object(pda, "production_dispatch_token", return_value=2), patch.object(
            pda, "executor_stop_active", return_value=True
        ):
            self.assertFalse(
                pda.production_maintenance_write(
                    {"device_fencing": "host-helper-v1"},
                    "lab",
                    "plex",
                    "resource",
                    "a" * 64,
                    ssh,
                )
            )
        ssh.assert_not_called()

    def test_lab_multi_step_stop_between_steps(self):
        from resolver.lab_multi_step import execute_lab_dns_then_app
        from resolver.lab_rollback_adapters import LabSystemdTransport

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as root:
            db = Path(root) / "lab.sqlite"
            db.touch()
            with patch.dict("os.environ", {"INFRAOPS_STAGING": "1"}):
                result = execute_lab_dns_then_app(
                    database=db,
                    dispatch="e" * 64,
                    dns_peer_healthy=lambda: True,
                    app_transport=LabSystemdTransport(),
                    stop=lambda: True,
                )
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result.get("writes", 0), 0)

    def test_lab_rollback_stop_blocks_apply(self):
        from resolver.lab_rollback_adapters import LabSystemdTransport, execute_lab_systemd_start_and_rollback

        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as root:
            db = Path(root) / "lab.sqlite"
            db.touch()
            with patch.dict("os.environ", {"INFRAOPS_STAGING": "1"}), patch(
                "resolver.lab_rollback_adapters.unified_executor_stop_active", return_value=True
            ):
                result = execute_lab_systemd_start_and_rollback(
                    database=db,
                    dispatch="f" * 64,
                    transport=LabSystemdTransport(),
                )
        self.assertEqual(result["status"], "blocked")
        self.assertEqual(result["reason"], "emergency_stop")

    def test_authorize_transport_write_stop_blocks(self):
        from resolver.recovery_authority import authorize_transport_write

        with patch("resolver.recovery_authority.unified_executor_stop_active", return_value=True):
            decision = authorize_transport_write(
                path_id="routeros.poe_lab",
                operation_class="lab",
                dispatch="a" * 64,
                target="poe:lab",
                before_state={"port": "ether8"},
                operation="cycle",
                platform_fence_token=1,
                management_evidence={
                    "independent": True,
                    "observed": 1,
                    "source": "local_reader",
                    "device": "lab",
                },
                dependency_evidence={
                    "ok": True,
                    "observed": 1,
                    "source": "trusted_probe",
                    "device": "lab",
                },
            )
        self.assertFalse(decision["allowed"])
        self.assertEqual(decision["reason"], "emergency_stop")


if __name__ == "__main__":
    unittest.main()
