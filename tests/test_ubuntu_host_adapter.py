import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from resolver.ubuntu_host_adapter import (
    UNSUPPORTED_OPERATIONS,
    admit_self_restart,
    capability_contract,
    host_reboot_contract,
    network_observation,
    parse_ip_link,
    parse_ip_route_default,
    self_healing_capability_report,
    self_healing_contract,
    systemd_health_contract,
)


class UbuntuHostAdapterTests(unittest.TestCase):
    def test_capability_contract_marks_production_writes_disabled(self):
        contract = capability_contract()
        self.assertEqual(contract["adapter"], "ubuntu")
        self.assertFalse(contract["production_write_enabled"])
        self.assertFalse(contract["rollback_capability"])
        self.assertIn("service_start", contract["supported_recovery_operations"])
        self.assertTrue(UNSUPPORTED_OPERATIONS <= set(contract["unsupported_operations"]))

    def test_network_observation_parses_links_and_routes(self):
        links = "1: lo: <LOOPBACK,UP,LOWER_UP>\n2: eth0: <BROADCAST,UP,LOWER_UP>\n"
        routes = "default via 192.168.7.1 dev eth0\n"
        obs = network_observation(
            links=links,
            routes=routes,
            dns_ok=True,
            internet_ok=False,
            management_ok=True,
            observed=100,
        )
        self.assertEqual(set(obs["interfaces"]), {"lo", "eth0"})
        self.assertEqual(obs["default_gateways"], ["192.168.7.1"])
        self.assertTrue(obs["routing_health"])
        self.assertFalse(obs["internet_reachability"])
        self.assertIn("mikrotik", obs["correlated_peers"])

    def test_json_routes_bind_health_to_route_interface(self):
        links = '[{"ifname":"eth0","ifindex":2,"operstate":"DOWN","flags":["BROADCAST"],"carrier":false},{"ifname":"eth1","ifindex":3,"operstate":"UP","flags":["UP"],"carrier":true}]'
        routes = '[{"dst":"default","gateway":"192.168.7.1","dev":"eth0","metric":100}]'
        obs = network_observation(links=links, routes=routes, observed=1)
        self.assertFalse(obs["routing_health"])
        routes_up = '[{"dst":"default","gateway":"192.168.7.1","dev":"eth1","metric":100}]'
        self.assertTrue(network_observation(links=links, routes=routes_up, observed=1)["routing_health"])

    def test_invalid_network_and_systemd_inputs_fail_closed(self):
        with self.assertRaises(ValueError):
            parse_ip_link("1: eth0: UP\n1: eth0: UP\n")
        with self.assertRaises(ValueError):
            parse_ip_route_default("default via bad_gateway dev eth0\n")
        with self.assertRaises(ValueError):
            systemd_health_contract("not-a-unit", active_state="active", invocation_id="inv")
        with self.assertRaises(ValueError):
            systemd_health_contract("app.service", active_state="active", invocation_id="")

    def test_self_heal_blocks_unresolved_external_writes(self):
        blocked = self_healing_contract(
            worker_heartbeat_fresh=False,
            unresolved_external_writes=True,
            database_ok=True,
        )
        self.assertFalse(blocked["self_restart_authorized"])
        reboot = host_reboot_contract(
            management_path_ok=True,
            physical_acceptance=False,
            reservation_durable=True,
        )
        self.assertFalse(reboot["unattended_production_reboot_enabled"])
        self.assertFalse(reboot["requires_physical_acceptance"])
        caps = self_healing_capability_report(integrated=True, tested=True)
        self.assertTrue(caps["implemented"])
        self.assertFalse(caps["production_accepted"])
        self.assertFalse(caps["unattended_production_reboot_enabled"])

    def test_admit_self_restart_requires_authoritative_state(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as root:
            db = Path(root) / "agent.sqlite"
            db.touch()
            denied = admit_self_restart(
                database=db,
                dispatch="c" * 64,
                unit="infraops-agent.service",
                heartbeat_age_seconds=120,
                consecutive_failures=3,
                budget_remaining=1,
                cooldown_ok=True,
                unresolved_external_writes=False,
                service_active_state="failed",
                stop_active=False,
            )
            self.assertFalse(denied["authorized"])
            with patch.dict("os.environ", {"INFRAOPS_UBUNTU_SELF_HEAL": "1"}):
                ok = admit_self_restart(
                    database=db,
                    dispatch="c" * 64,
                    unit="infraops-agent.service",
                    heartbeat_age_seconds=120,
                    consecutive_failures=3,
                    budget_remaining=1,
                    cooldown_ok=True,
                    unresolved_external_writes=False,
                    service_active_state="failed",
                    stop_active=False,
                )
                self.assertTrue(ok["authorized"])
                blocked = admit_self_restart(
                    database=db,
                    dispatch="d" * 64,
                    unit="infraops-agent.service",
                    heartbeat_age_seconds=120,
                    consecutive_failures=3,
                    budget_remaining=1,
                    cooldown_ok=True,
                    unresolved_external_writes=True,
                    service_active_state="failed",
                    stop_active=False,
                )
                self.assertEqual(blocked["reason"], "unresolved_writes")


if __name__ == "__main__":
    unittest.main()
