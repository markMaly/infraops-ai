"""F78–F86 foundations: smart-home dependency/battery/dashboard, Pi/DNS fleet, NUC, QNAP, Plex, HDHomeRun."""
import tempfile
import unittest
from pathlib import Path

from resolver.smarthome_dependency_recovery import (
    correlate_dependencies,
    smarthome_dependency_collect,
    smarthome_dependency_enrollment,
    smarthome_dependency_snapshot,
)
from resolver.smarthome_battery import project_battery, smarthome_battery_collect, smarthome_battery_enrollment, smarthome_battery_snapshot
from resolver.smarthome_dashboard import build_smarthome_dashboard, smarthome_dashboard_collect, smarthome_dashboard_snapshot
from resolver.raspberry_pi_fleet import project_pi_health, raspberry_pi_collect, raspberry_pi_enrollment, raspberry_pi_snapshot
from resolver.technitium_fleet import compare_fleet, technitium_fleet_collect, technitium_fleet_enrollment, technitium_fleet_snapshot
from resolver.nuc_control_plane import nuc_control_plane_collect, nuc_control_plane_enrollment, nuc_control_plane_snapshot, project_nuc_health
from resolver.qnap_storage import project_qnap_storage, qnap_storage_collect, qnap_storage_enrollment, qnap_storage_snapshot
from resolver.plex_media import plex_media_collect, plex_media_enrollment, plex_media_snapshot, project_plex
from resolver.hdhomerun_tv import hdhomerun_collect, hdhomerun_enrollment, hdhomerun_snapshot, project_hdhomerun


class SmartHomeDependencyTests(unittest.TestCase):
    def test_correlates_ap_outage_and_never_auto_restarts(self):
        enrollment = [{"site": "bernolakovo", "device": "fibaro-hc3", "depends_on": "ap1", "recovery_contract": "zyxel_wifi_observe"}]
        result = correlate_dependencies(enrollment, {"wifi": {"ap1": {"status": "OFFLINE"}}, "integrations": [], "twin": {}})
        self.assertTrue(result["correlated_groups"])
        self.assertFalse(result["automatic_restart_all_devices"])
        with self.assertRaises(ValueError):
            smarthome_dependency_enrollment([dict(enrollment[0], recovery_contract="shell")])


class SmartHomeBatteryTests(unittest.TestCase):
    def test_sparse_data_skips_false_predictions(self):
        projected = project_battery({"battery_percent": 15, "available": True}, [])
        self.assertTrue(projected["sparse_data"])
        self.assertIsNone(projected["estimated_days_remaining"])
        self.assertTrue(projected["low_battery"])
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            smarthome_battery_collect(
                db,
                [{"device": "valve1", "kind": "netatmo_valve", "room": "living"}],
                [{"device": "valve1", "battery_percent": 12, "available": True}],
                100,
            )
            snap = smarthome_battery_snapshot(db, 100)
            self.assertEqual(snap["reminders"][0]["device"], "valve1")


class SmartHomeDashboardTests(unittest.TestCase):
    def test_blocks_security_actions(self):
        dash = build_smarthome_dashboard(
            [{"site": "bernolakovo", "rooms": ["living"]}],
            {"twin": {"controller": "ok", "rooms": {"living": "ok"}}, "health": {"integrations": []}, "heating": {}, "battery": {"devices": []}, "network": {}, "incidents": []},
        )
        self.assertTrue(dash["security_sensitive_actions_blocked"])
        self.assertFalse(dash["autonomous_unlock"])
        self.assertIn("unlock", dash["sites"][0]["blocked_actions"])


class RaspberryPiFleetTests(unittest.TestCase):
    def test_dns_redundancy_guard(self):
        enrollment = [
            {"device": "dns1", "role": "dns1", "management_independent": True},
            {"device": "dns2", "role": "dns2", "management_independent": True},
        ]
        raspberry_pi_enrollment(enrollment)
        with self.assertRaises(ValueError):
            raspberry_pi_enrollment([dict(enrollment[0], management_independent=False)])
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            raspberry_pi_collect(
                db,
                enrollment,
                [
                    {"device": "dns1", "temperature_c": 85, "systemd_ok": True},
                    {"device": "dns2", "disk_used_percent": 95, "systemd_ok": True},
                ],
                50,
            )
            snap = raspberry_pi_snapshot(db, 50)
            self.assertFalse(snap["simultaneous_dns_maintenance"])
            self.assertTrue(snap["dns_maintenance_blocked"])


class TechnitiumFleetTests(unittest.TestCase):
    def test_compare_never_blind_overwrites(self):
        enrollment = [
            {"device": "dns1", "role": "dns1", "endpoint": "https://dns1.lan.krekynator.com"},
            {"device": "dns2", "role": "dns2", "endpoint": "https://dns2.lan.krekynator.com"},
        ]
        technitium_fleet_enrollment(enrollment)
        result = compare_fleet({
            "dns1": {"available": True, "zones": ["lan"], "blocklists": ["a"], "forwarders": [], "resolver_settings": {}, "doh_enabled": True, "dot_enabled": True, "certificate_ok": True, "cache_policy": "default", "latency_ms": 2},
            "dns2": {"available": True, "zones": ["lan"], "blocklists": ["b"], "forwarders": [], "resolver_settings": {}, "doh_enabled": True, "dot_enabled": True, "certificate_ok": True, "cache_policy": "default", "latency_ms": 3},
        })
        self.assertFalse(result["automatic_sync"])
        self.assertFalse(result["blind_overwrite"])
        self.assertTrue(result["preserve_verified_dns"])
        self.assertTrue(result["drift"])


class NucControlPlaneTests(unittest.TestCase):
    def test_rejects_monitoring_only_self_health(self):
        spec = nuc_control_plane_enrollment([{"device": "nuc", "require_independent_probes": True}])[0]
        unknown = project_nuc_health(spec, {"monitoring_stack": {"grafana": "up", "prometheus": "up"}})
        self.assertEqual(unknown["failure_kind"], "missing_independent_probes")
        ok = project_nuc_health(spec, {"independent_probes": {"cpu_percent": 10, "memory_percent": 20, "disk_percent": 30, "docker_ok": True}})
        self.assertEqual(ok["status"], "observed")
        self.assertFalse(ok["monitoring_stack"]["used_as_sole_source"])


class QnapStorageTests(unittest.TestCase):
    def test_detects_degraded_without_rebuild(self):
        spec = qnap_storage_enrollment([{"device": "qnap", "pools": ["rpool"], "disks": ["sda"], "nas_metrics": []}])[0]
        result = project_qnap_storage(spec, {"pools": {"rpool": {"status": "degraded", "used_percent": 91}}, "disks": {"sda": {"smart_ok": False, "temperature_c": 60, "error_count": 2}}})
        kinds = {d["kind"] for d in result["detections"]}
        self.assertIn("degraded_storage", kinds)
        self.assertFalse(result["automatic_rebuild"])


class PlexMediaTests(unittest.TestCase):
    def test_playback_safe_default(self):
        with self.assertRaises(ValueError):
            plex_media_enrollment([{"device": "qnap", "service": "plex", "storage_device": "qnap", "allow_restart_during_playback": True}])
        result = project_plex(
            {"device": "qnap", "service": "plex", "storage_device": "qnap", "allow_restart_during_playback": False},
            {"server_available": True, "active_sessions": [{"state": "playing"}], "storage_ok": False},
        )
        self.assertTrue(result["playback_active"])
        self.assertFalse(result["automatic_restart"])
        self.assertTrue(any(c["dependency"] == "qnap_storage" for c in result["correlations"]))


class HdHomeRunTests(unittest.TestCase):
    def test_local_only_and_no_interrupt(self):
        with self.assertRaises(ValueError):
            hdhomerun_enrollment([{"device": "tv", "base_url": "https://cloud.example", "tuners": 4}])
        result = project_hdhomerun(
            {"device": "tv", "base_url": "http://192.168.7.50", "tuners": 4},
            {"discover": {"FriendlyName": "HDHR", "DeviceID": "ABC"}, "status": [{"Resource": "tuner0", "SignalStrength": 40, "SignalQuality": 40, "Frequency": 1}], "network_ok": True, "plex_ok": True},
        )
        self.assertFalse(result["interrupt_active_sessions"])
        self.assertTrue(any(d["kind"] == "reception_weak" for d in result["detections"]))
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            hdhomerun_collect(db, [{"device": "tv", "base_url": "http://192.168.7.50", "tuners": 4}], [{"device": "tv", "discover": {"FriendlyName": "HDHR"}, "status": []}], now=10)
            self.assertEqual(hdhomerun_snapshot(db, 10)["devices"][0]["device"], "tv")
