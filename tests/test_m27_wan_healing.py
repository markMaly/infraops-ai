"""F153–F158 WAN self-healing foundations."""
import unittest

from resolver.wan_autonomous_healing import (
    complete_internet_outage,
    multiwan_failover_verify,
    starlink_degradation,
    teltonika_recovery,
    wan_failure_diagnosis,
    wan_performance_recovery,
)
from resolver.wan_recovery import wan_recovery_enrollment


class WanFailureDiagnosisTests(unittest.TestCase):
    def test_single_ping_insufficient(self):
        binding = wan_recovery_enrollment([{
            "instance": "home", "primary": "starlink", "backup": "teltonika", "lan_probe": "lan",
        }])["home"]
        result = wan_failure_diagnosis(
            binding,
            [
                {"ok": False, "destination": "1.1.1.1", "path_id": "starlink", "observed": 1000.0},
                {"ok": True, "destination": "8.8.8.8", "path_id": "starlink", "observed": 1000.0},
            ],
            {},
        )
        self.assertEqual(result["reason"], "single_probe_failure_not_outage")
        dup = wan_failure_diagnosis(
            binding,
            [
                {"ok": False, "destination": "1.1.1.1", "path_id": "starlink", "observed": 1000.0},
                {"ok": False, "destination": "1.1.1.1", "path_id": "starlink", "observed": 1000.0},
            ],
            {"dns": True},
        )
        self.assertEqual(dup["reason"], "independent_probes_required")
        missing_ts = wan_failure_diagnosis(
            binding,
            [
                {"ok": False, "destination": "1.1.1.1", "path_id": "starlink"},
                {"ok": False, "destination": "8.8.8.8", "path_id": "starlink"},
            ],
            {"dns": True},
        )
        self.assertEqual(missing_ts["reason"], "independent_probes_required")


class StarlinkTests(unittest.TestCase):
    def test_no_continuous_reboot(self):
        with self.assertRaises(ValueError):
            starlink_degradation({}, ["continuous_reboot"])
        result = starlink_degradation({"packet_loss": 0.1, "ethernet_ok": True, "router_ok": True}, ["read_status"])
        self.assertEqual(result["classification"], "temporary_satellite_degradation")
        self.assertFalse(result["continuous_reboot"])


class TeltonikaTests(unittest.TestCase):
    def test_prefers_reconnect_before_restart(self):
        result = teltonika_recovery(
            {"device": "rut", "model": "RUTX50", "capabilities": ["reconnect_data", "modem_restart", "read_status"]},
            {"data_session_failed": True, "primary_wan_protected": True},
        )
        self.assertEqual(result["preferred_action"], "reconnect_data")
        self.assertFalse(result["modem_restart_first"])


class MultiwanVerifyTests(unittest.TestCase):
    def test_no_competing_controller(self):
        enrollment = [
            {"id": "starlink", "role": "primary", "wan_health_id": "s1", "interface": "ether1", "marks": ["wan1"]},
            {"id": "teltonika", "role": "backup", "wan_health_id": "t1", "interface": "ether2", "marks": ["wan2"]},
        ]
        result = multiwan_failover_verify(
            enrollment, True, True,
            {"independent_failure_evidence": True, "routing_via_backup": True, "internet_via_backup": True, "dns_ok": True, "management_ok": True, "hysteresis_respected": True, "starlink_stable_for_failback": True},
        )
        self.assertFalse(result["competing_controller"])
        self.assertTrue(result["repeated_switching_prevented"])
        self.assertTrue(result["failback_ready"])
        open_hyst = multiwan_failover_verify(
            enrollment, True, True,
            {"independent_failure_evidence": True, "routing_via_backup": True, "internet_via_backup": True, "dns_ok": True, "management_ok": True, "starlink_stable_for_failback": True},
        )
        self.assertFalse(open_hyst["failback_ready"])
        self.assertFalse(open_hyst["repeated_switching_prevented"])


class PerformanceAndOutageTests(unittest.TestCase):
    def test_ai_cannot_modify_queues_and_no_write_replay(self):
        perf = wan_performance_recovery({"latency_ms": 250, "packet_loss": 0.05, "queue_drops": 10}, ["review_queues"])
        self.assertFalse(perf["ai_only_queue_modify"])
        outage = complete_internet_outage({"local_ok": True, "management_ok": True}, [{"kind": "write"}])
        self.assertFalse(outage["replay_queued_physical_writes"])
        self.assertFalse(outage["cloud_ai_required"])
