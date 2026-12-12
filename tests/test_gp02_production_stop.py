import unittest
from unittest.mock import Mock,patch
from resolver import production_device_adapters as adapters


class ProductionEmergencyStopTests(unittest.TestCase):
    def test_token_read_denied_when_stopped(self):
        with patch.object(adapters,"executor_stop_active",return_value=True):
            with self.assertRaisesRegex(ValueError,"emergency stop"):
                adapters.production_dispatch_token("service:dns1","a"*64)

    def test_service_transport_denied(self):
        ssh=Mock()
        with patch.object(adapters,"production_dispatch_token",return_value=1),patch.object(adapters,"executor_stop_active",return_value=True):
            self.assertFalse(adapters.production_service_write(
                {"device_fencing":"host-helper-v1"},"dns1","dns.service","start","a"*64,
                {"ActiveState":"inactive","InvocationID":"b"*32},ssh))
        ssh.assert_not_called()

    def test_docker_transport_denied(self):
        with patch.object(adapters,"production_dispatch_token",return_value=1),patch.object(adapters,"executor_stop_active",return_value=True),patch.object(adapters.subprocess,"run") as run:
            self.assertFalse(adapters.production_docker_write("grafana","b"*64,"a"*64))
        run.assert_not_called()

    def test_maintenance_transport_denied(self):
        for kind in ("plex","certificate","fibaro","wan"):
            with self.subTest(kind=kind):
                ssh=Mock()
                with patch.object(adapters,"production_dispatch_token",return_value=1),patch.object(adapters,"executor_stop_active",return_value=True):
                    self.assertFalse(adapters.production_maintenance_write(
                        {"device_fencing":"host-helper-v1"},"lab",kind,"resource","a"*64,ssh))
                ssh.assert_not_called()
