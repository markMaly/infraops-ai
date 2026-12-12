"""F69–F77 foundation regressions: classification, Zyxel, ports, Multi-WAN, Fibaro twin, Netatmo."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from resolver.device_classification import (
    classify_evidence,
    device_classification_collect,
    device_classification_enrollment,
    device_classification_snapshot,
    mac_is_randomized,
    normalize_mac,
)
from resolver.zyxel_wifi import zyxel_discover_capabilities, zyxel_wifi_collect, zyxel_wifi_enrollment, zyxel_wifi_snapshot
from resolver.wifi_rf_optimizer import wifi_rf_collect, wifi_rf_enrollment, wifi_rf_recommendations, wifi_rf_snapshot
from resolver.port_intelligence import (
    detect_port_anomalies,
    port_intelligence_collect,
    port_intelligence_enrollment,
    port_intelligence_snapshot,
    project_port_observation,
)
from resolver.multiwan_intelligence import evaluate_path_quality, multiwan_collect, multiwan_enrollment, multiwan_snapshot
from resolver.connectivity_investigation import connectivity_one_click, investigate_path, connectivity_enrollment
from resolver.fibaro_twin import fibaro_twin_collect, fibaro_twin_enrollment, fibaro_twin_project, fibaro_twin_snapshot
from resolver.smarthome_integration_health import (
    classify_integration_health,
    smarthome_health_collect,
    smarthome_health_enrollment,
    smarthome_health_snapshot,
)
from resolver.netatmo_heating import (
    detect_heating_anomalies,
    netatmo_heating_collect,
    netatmo_heating_enrollment,
    netatmo_heating_project,
    netatmo_heating_snapshot,
)


class DeviceClassificationTests(unittest.TestCase):
    def test_randomized_mac_does_not_merge_with_oui_identity(self):
        mac = "02:11:22:33:44:55"
        self.assertTrue(mac_is_randomized(mac))
        result = classify_evidence({"mac": mac, "hostname": "iphone"}, {})
        self.assertTrue(result["randomized_mac"])
        self.assertFalse(result["auto_enroll"])
        self.assertEqual(result["authority"], "none")
        self.assertTrue(result["identity_key"].startswith("rand:"))

    def test_enrolled_mac_wins_and_never_auto_enrolls(self):
        mac = normalize_mac("dc:2c:6e:11:22:33")
        enrolled = device_classification_enrollment([{"device": "CCR2004-Core", "mac": mac, "class": "network_infrastructure"}])
        result = classify_evidence({"mac": mac, "hostname": "guest-laptop"}, enrolled)
        self.assertEqual(result["class"], "network_infrastructure")
        self.assertEqual(result["confidence"], 1.0)
        self.assertFalse(result["auto_enroll"])

    def test_persistence_and_history(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            mac = "B8:27:EB:00:00:01"
            device_classification_collect(db, [{"mac": mac, "hostname": "dns1", "ip": "192.168.7.36", "switch": "CRS310-SERVEROVNA", "port": "ether2"}], [], 100)
            device_classification_collect(db, [{"mac": mac, "hostname": "dns1", "ip": "192.168.7.37", "switch": "CRS310-SERVEROVNA", "port": "ether3"}], [], 160)
            snap = device_classification_snapshot(db, 160)
            self.assertEqual(snap["devices"][0]["class"], "raspberry_pi")
            self.assertEqual(len(snap["devices"][0]["ip_history"]), 2)
            self.assertFalse(snap["auto_enroll"])


class ZyxelWifiTests(unittest.TestCase):
    def setUp(self):
        self.entries = [{"device": "nebula", "site_id": "site1", "reads": ["online-status", "ap-clients"], "switch_bindings": {"ap1": {"switch": "CRS328", "port": "ether10"}}}]
        self.trusted = [{"integration": "zyxel_nebula", "device": "nebula", "endpoint": "https://api.nebula.zyxel.com"}]

    def test_rejects_undocumented_reads_and_non_official_origin(self):
        with self.assertRaises(ValueError):
            zyxel_wifi_enrollment([dict(self.entries[0], reads=["private-endpoint"])], self.trusted)
        with self.assertRaises(ValueError):
            zyxel_wifi_enrollment(self.entries, [dict(self.trusted[0], endpoint="https://evil.example")])
        caps = zyxel_discover_capabilities(["online-status"])
        self.assertFalse(caps["undocumented_endpoints"])

    def test_collect_reports_limitations_without_writes(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            service = Mock()
            service.resolve_for_adapter.return_value = {"endpoint": "https://api.nebula.zyxel.com", "api_key": "k"}

            def reader(spec, profile, path, body=None, method="GET"):
                if "online-status" in path:
                    return [{"devId": "ap1", "currentStatus": "ONLINE"}]
                return [{"macAddress": "AA:BB:CC:DD:EE:FF", "wifiStation": {"signal": -82, "band": "band5", "channel": 36, "status": "ONLINE"}, "connectedTo": "ap1"}]

            zyxel_wifi_collect(db, self.entries, self.trusted, service, reader=reader, now=100)
            snap = zyxel_wifi_snapshot(db, 100)
            self.assertEqual(snap["sites"][0]["switch_port_bindings"][0]["port"], "ether10")
            self.assertTrue(any(d["kind"] == "weak_coverage" for d in snap["sites"][0]["detections"]))
            self.assertFalse(snap["sites"][0]["automatic_repair"])

    def test_collects_wlan_settings_and_site_clients(self):
        entries = [{
            "device": "nebula",
            "site_id": "site1",
            "reads": ["online-status", "site-clients", "wlan-settings"],
        }]
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            service = Mock()
            service.resolve_for_adapter.return_value = {"endpoint": "https://api.nebula.zyxel.com", "api_key": "k"}

            def reader(spec, profile, path, body=None, method="GET"):
                if "online-status" in path:
                    return [{"devId": "ap1", "currentStatus": "ONLINE"}]
                if "wlan-settings" in path:
                    return [{"ssid": "corp", "enabled": True, "band": "band5", "vlan": 10}]
                return [{"macAddress": "AA:BB:CC:DD:EE:11", "connectedTo": "ap1", "ssid": {"name": "corp"}, "lastSeen": 100}]

            zyxel_wifi_collect(db, entries, self.trusted, service, reader=reader, now=100)
            site = zyxel_wifi_snapshot(db, 100)["sites"][0]
            self.assertEqual(site["wlan_settings"][0]["ssid"], "corp")
            self.assertEqual(site["site_clients"][0]["mac"], "AA:BB:CC:DD:EE:11")
            self.assertTrue(site["collection_ok"])
            self.assertFalse(site["poe_cycle_authorized"])


class WifiRfTests(unittest.TestCase):
    def test_protects_iot_and_never_auto_applies(self):
        enrollment = wifi_rf_enrollment([{"site": "nebula", "protect_iot": True, "iot_macs": ["11:22:33:44:55:66"]}])
        snap = {
            "clients": [
                {"mac": "11:22:33:44:55:66", "band": "band5", "rssi": -70, "channel": 36, "status": "ONLINE"},
                {"mac": "AA:BB:CC:DD:EE:01", "band": "band5", "rssi": -85, "channel": 36, "status": "ONLINE"},
            ],
            "access_points": [{"dev_id": "ap1", "status": "ONLINE"}],
        }
        result = wifi_rf_recommendations(snap, enrollment[0])
        self.assertFalse(result["automatic_apply"])
        self.assertTrue(any(r["action"] == "protect_2_4ghz_iot" for r in result["recommendations"]))
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            wifi_rf_collect(
                db,
                [{"site": "nebula", "protect_iot": True, "iot_macs": []}],
                {"sites": [{"device": "nebula", "actionable": True, "historical_only": False, **snap}]},
                50,
            )
            self.assertFalse(wifi_rf_snapshot(db, 50)["automatic_apply"])


class PortIntelligenceTests(unittest.TestCase):
    def test_fdb_alone_never_confirms_attachment(self):
        enrollment = port_intelligence_enrollment([{"device": "CRS310-SERVEROVNA", "ports": ["ether2"], "uplinks": ["sfp-sfpplus1"], "management_ports": []}])
        projected = project_port_observation(enrollment["CRS310-SERVEROVNA"], {"port": "ether2", "fdb_macs": ["AA:BB:CC:DD:EE:FF"], "running": True})
        self.assertEqual(projected["attachment_confidence"], "fdb_direction_only")
        self.assertIsNone(projected["connected_device"])
        self.assertFalse(projected["direct_physical_attachment_confirmed"])
        dets = detect_port_anomalies({"port": "sfp-sfpplus1", "role": "uplink", "running": False, "errors": {"crc": 3}})
        self.assertTrue(any(d["kind"] == "unexpected_cable_disconnection" for d in dets))
        self.assertTrue(any(d["kind"] == "crc_errors" for d in dets))

    def test_collect_snapshot(self):
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            enrollment = [{"device": "CCR2004-Core", "ports": ["ether1"], "uplinks": ["sfp-sfpplus1"], "management_ports": []}]
            port_intelligence_collect(db, enrollment, [{"device": "CCR2004-Core", "port": "ether1", "running": True, "link_speed": "1Gbps", "attachment_basis": "administrator_enrolled", "connected_device": "NUC"}], 10)
            snap = port_intelligence_snapshot(db, 10)
            self.assertFalse(snap["direct_physical_attachment_confirmed"])
            self.assertEqual(snap["ports"][0]["attachment_confidence"], "administrator_enrolled")


class MultiWanIntelligenceTests(unittest.TestCase):
    def test_requires_preferred_and_never_overwrites(self):
        enrollment = [
            {"id": "starlink", "role": "primary", "wan_health_id": "starlink", "interface": "ether1", "marks": ["wan1"]},
            {"id": "teltonika", "role": "backup", "wan_health_id": "teltonika", "interface": "ether2", "marks": ["wan2"]},
        ]
        specs = multiwan_enrollment(enrollment)
        self.assertEqual(specs["starlink"]["role"], "primary")
        self.assertEqual(evaluate_path_quality({"latency_ms": 200})["quality"], "degraded_latency")
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            multiwan_collect(db, enrollment, [{"id": "starlink", "status": "healthy"}, {"id": "teltonika", "status": "healthy"}], {"starlink": {"latency_ms": 40}}, 20)
            snap = multiwan_snapshot(db, 20)
            self.assertFalse(snap["overwrites_multiwan_v10"])
            self.assertFalse(snap["automatic_failover"])
            self.assertTrue(any(r["action"] == "retain_existing_multiwan_v10" for r in snap["recommendations"]))


class ConnectivityInvestigationTests(unittest.TestCase):
    def test_evidence_backed_not_generic(self):
        spec = connectivity_enrollment([{"instance": "client-a", "client_ip": "192.168.7.50", "expected_dns": "dns1", "expected_wan": "starlink"}])["client-a"]
        result = investigate_path(spec, {
            "client": {"reachable": True, "mac": "AA:BB:CC:DD:EE:FF"},
            "wifi": {"associated": True, "rssi": -90, "ap_status": "ONLINE"},
            "switch": {"uplink_running": True},
            "core_router": {"reachable": True},
            "dns": {"success": True, "server": "dns1"},
            "wan": {"status": "healthy"},
            "external": {"reachable": True},
        })
        self.assertFalse(result["generic_advice"])
        self.assertEqual(result["explanation"]["summary"], "wireless_signal_weak")
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            snap = connectivity_one_click(db, "client-a", [spec], {"wifi": {"associated": True, "rssi": -40, "ap_status": "ONLINE"}, "client": {"reachable": True}, "switch": {"uplink_running": True}, "core_router": {"reachable": True}, "dns": {"success": True, "server": "dns1"}, "wan": {"status": "healthy"}, "external": {"reachable": True}}, now=5)
            self.assertEqual(snap["investigations"][0]["explanation"]["summary"], "path_appears_healthy")


class FibaroTwinTests(unittest.TestCase):
    def test_strips_secrets_and_names(self):
        entries = [{"device": "hc3", "device_ids": [1, 2], "room_ids": [10], "scene_ids": [20], "network_dependencies": {1: "CRS310-OBYVACKA"}}]
        trusted = [{"integration": "fibaro", "device": "hc3", "endpoint": "https://hc3.example"}]
        spec = fibaro_twin_enrollment(entries, trusted)[0]
        inventory = {
            "controller_ok": True,
            "devices": [{"id": 1, "name": "Living Room Light", "roomID": 10, "enabled": True, "interfaces": ["quickApp"], "properties": {"dead": False, "batteryLevel": 80, "secret": "x"}}],
            "rooms": [{"id": 10, "name": "Living Room"}],
            "scenes": [{"id": 20, "enabled": True, "name": "Good Night"}],
        }
        result = fibaro_twin_project(spec, inventory)
        blob = json.dumps(result)
        self.assertNotIn("Living Room", blob)
        self.assertNotIn("secret", blob)
        self.assertTrue(result["privacy"]["cloud_safe"])
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            fibaro_twin_collect(db, entries, trusted, lambda spec: inventory, 30)
            snap = fibaro_twin_snapshot(db, 30)
            self.assertFalse(snap["privacy"]["names_retained"])


class SmartHomeHealthTests(unittest.TestCase):
    def test_distinguishes_integration_vs_device_failure(self):
        self.assertEqual(classify_integration_health({"authentication": False, "api_connectivity": True})["failure_kind"], "expired_or_invalid_credentials")
        self.assertEqual(classify_integration_health({
            "authentication": True, "api_connectivity": True, "data_freshness_seconds": 10,
            "devices": [{"reachable": False}, {"reachable": False}],
        })["status"], "device_failures")
        enrollment = smarthome_health_enrollment([{"integration": "netatmo", "device": "heating", "dependency": "cloud"}])
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            for i in range(3):
                smarthome_health_collect(db, enrollment, [{"integration": "netatmo", "device": "heating", "authentication": False, "api_connectivity": False}], 100 + i * 60)
            snap = smarthome_health_snapshot(db, 220)
            self.assertTrue(snap["integrations"][0]["persistent_warning"])


class NetatmoHeatingTests(unittest.TestCase):
    def test_official_origin_and_anomaly_detection(self):
        entries = [{"device": "heat", "home_id": "home1", "room_ids": ["room1"]}]
        trusted = [{"integration": "netatmo", "device": "heat", "endpoint": "https://api.netatmo.com"}]
        spec = netatmo_heating_enrollment(entries, trusted)[0]
        with self.assertRaises(ValueError):
            netatmo_heating_enrollment(entries, [dict(trusted[0], endpoint="https://evil.example")])
        payload = {"body": {"home": {"rooms": [{"id": "room1", "therm_measured_temperature": 18.0, "therm_setpoint_temperature": 22.0, "heating_power_request": 50, "reachable": True}], "modules": [{"id": "v1", "type": "NRV", "room_id": "room1", "reachable": True, "valve_opening": 0, "battery_state": "low"}]}}}
        result = netatmo_heating_project(spec, payload)
        kinds = {d["kind"] for d in result["detections"]}
        self.assertIn("heating_demand_without_temperature_response", kinds)
        self.assertIn("conflicting_thermostat_and_radiator_state", kinds)
        self.assertIn("low_battery", kinds)
        self.assertFalse(result["writes_enabled"])
        dets = detect_heating_anomalies(result["rooms"], result["modules"])
        self.assertTrue(dets)
        with tempfile.TemporaryDirectory() as d:
            db = Path(d) / "db"
            service = Mock()
            service.resolve_for_adapter.return_value = {"endpoint": "https://api.netatmo.com", "access_token": "t"}
            netatmo_heating_collect(db, entries, trusted, service, reader=lambda spec, profile: payload, now=40)
            snap = netatmo_heating_snapshot(db, 40)
            self.assertFalse(snap["writes_enabled"])
            self.assertEqual(snap["homes"][0]["home_id"], "home1")


if __name__ == "__main__":
    unittest.main()
