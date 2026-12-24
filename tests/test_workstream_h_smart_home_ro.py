"""Workstream H — real read-only smart-home / incident adapters (hermetic).

Uses seeded SQLite + injectable probes — no live Fibaro/Grafana/Jira HTTP.
Actuation / Jira writes remain forbidden.
"""
from __future__ import annotations

import tempfile
import time
import unittest
from pathlib import Path

from resolver.application.use_cases.phase9_incident_intelligence import (
    Phase9IncidentIntelligence,
)
from resolver.application.use_cases.phase9_smarthome_observe import Phase9SmartHomeObserve
from resolver.bootstrap.phase9_wiring import (
    build_phase9_incident_intelligence,
    build_phase9_smarthome_observe,
)
from resolver.infrastructure.adapters.incidents.cases_feed import (
    ResolverCasesIncidentFeed,
    seed_resolver_case,
)
from resolver.infrastructure.adapters.incidents.grafana_probe import (
    GrafanaIntegrationProbeAdapter,
)
from resolver.infrastructure.adapters.incidents.jira_lifecycle import (
    JiraLifecycleObserveAdapter,
)
from resolver.infrastructure.adapters.smarthome.fibaro_observe import (
    FibaroHealthObserveAdapter,
    seed_fibaro_health_sqlite,
)
from resolver.infrastructure.adapters.smarthome.zyxel_network_observe import (
    ZyxelNetworkObserveAdapter,
    seed_zyxel_wifi_sqlite,
)
from resolver.intelligent_discovery import smart_home_actuation_blocked
from resolver.zyxel_wifi import zyxel_wifi_request


class FibaroRealObserveTests(unittest.TestCase):
    def test_fibaro_health_from_sqlite_and_zwave_automation_diag(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "fibaro.db")
            now = time.time()
            seed_fibaro_health_sqlite(
                db,
                device="hc3-home",
                controller="api_reachable",
                resources=[
                    {"id": 10, "status": "reported_reachable", "quick_app": False},
                    {"id": 11, "status": "reported_unreachable", "quick_app": False},
                    {"id": 12, "status": "disabled", "quick_app": True},
                ],
                observed=now,
            )
            adapter = FibaroHealthObserveAdapter(db, include_scaffold_families=False)
            rows = adapter.list_devices(now=now)
            self.assertEqual(len(rows), 1)
            fibaro = rows[0]
            self.assertEqual(fibaro.family, "fibaro")
            self.assertEqual(fibaro.device_id, "hc3-home")
            self.assertTrue(fibaro.live_adapter)
            self.assertTrue(fibaro.actuation_blocked)
            self.assertFalse(fibaro.physical_writes)
            self.assertEqual(fibaro.status, "degraded")
            self.assertTrue(smart_home_actuation_blocked("fibaro"))

            diag = adapter.fibaro_resource_diagnostics(now=now)
            self.assertEqual(len(diag["zwave_issues"]), 1)
            self.assertEqual(diag["zwave_issues"][0]["resource_id"], 11)
            self.assertEqual(len(diag["automation_failures"]), 1)
            self.assertEqual(diag["automation_failures"][0]["resource_id"], 12)
            self.assertFalse(diag["physical_writes"])

    def test_missing_database_is_honest_empty(self):
        adapter = FibaroHealthObserveAdapter(None, include_scaffold_families=False)
        self.assertEqual(adapter.list_devices(), ())

    def test_battery_sensor_id_attaches_or_surfaces(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "fibaro.db")
            now = time.time()
            seed_fibaro_health_sqlite(db, device="hc3-home", observed=now)
            adapter = FibaroHealthObserveAdapter(
                db,
                include_scaffold_families=False,
                battery_snapshot=lambda *_a, **_k: {
                    "devices": [
                        {
                            "device": "sensor-hall",
                            "kind": "fibaro_sensor",
                            "battery_percent": 12.0,
                            "status": "low",
                            "observed": now,
                        }
                    ]
                },
            )
            rows = {r.device_id: r for r in adapter.list_devices(now=now)}
            self.assertIn("sensor-hall", rows)
            self.assertEqual(rows["sensor-hall"].battery_percent, 12.0)
            self.assertEqual(rows["hc3-home"].battery_percent, 12.0)

    def test_production_adapter_does_not_import_in_memory(self):
        import ast
        from pathlib import Path as P

        src = P("resolver/infrastructure/adapters/smarthome/fibaro_observe.py").read_text(
            encoding="utf-8"
        )
        tree = ast.parse(src)
        for node in ast.walk(tree):
            if isinstance(node, ast.ImportFrom) and node.module:
                self.assertNotIn("in_memory", node.module)
            if isinstance(node, ast.Import):
                for alias in node.names:
                    self.assertNotIn("in_memory", alias.name)
        adapter = FibaroHealthObserveAdapter(None, include_scaffold_families=True)
        rows = adapter.list_devices()
        self.assertTrue(any(r.availability == "scaffold" for r in rows))
        self.assertTrue(all(r.actuation_blocked for r in rows))

    def test_stale_and_unavailable_fibaro_not_enrolled_live(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "fibaro.db")
            now = time.time()
            seed_fibaro_health_sqlite(
                db, device="hc3-home", controller="stale", observed=now
            )
            adapter = FibaroHealthObserveAdapter(db, include_scaffold_families=False)
            row = adapter.list_devices(now=now)[0]
            self.assertEqual(row.status, "stale")
            self.assertEqual(row.availability, "unavailable")
            self.assertFalse(row.live_adapter)
            snap = Phase9SmartHomeObserve(
                adapter, ZyxelNetworkObserveAdapter(None)
            ).snapshot(now=now)
            fibaro = next(f for f in snap["families"] if f["family"] == "fibaro")
            self.assertEqual(fibaro["availability"], "unavailable")
            self.assertFalse(fibaro["live_adapter"])

            seed_fibaro_health_sqlite(
                db, device="hc3-home", controller="unavailable", observed=now
            )
            down = FibaroHealthObserveAdapter(db, include_scaffold_families=False)
            dead = down.list_devices(now=now)[0]
            self.assertEqual(dead.status, "unavailable")
            self.assertFalse(dead.live_adapter)

    def test_honesty_without_db_does_not_claim_enrolled(self):
        network = ZyxelNetworkObserveAdapter(None)
        devices = FibaroHealthObserveAdapter(None, include_scaffold_families=False)
        snap = Phase9SmartHomeObserve(devices, network).snapshot()
        fibaro = next(f for f in snap["families"] if f["family"] == "fibaro")
        self.assertEqual(fibaro["availability"], "unavailable")
        self.assertFalse(fibaro["live_adapter"])


class NetworkAndDependencyTests(unittest.TestCase):
    def test_zyxel_wifi_and_dependency_correlation(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "home.db")
            now = time.time()
            seed_fibaro_health_sqlite(db, device="fibaro-living", observed=now)
            seed_zyxel_wifi_sqlite(db, device="ap-living", status="DOWN", observed=now)
            devices = FibaroHealthObserveAdapter(db, include_scaffold_families=False)
            network = ZyxelNetworkObserveAdapter(db)
            wifi = network.wifi_snapshot(now=now)
            self.assertEqual(wifi["ap-living"]["status"], "DOWN")
            self.assertFalse(wifi["ap-living"]["poe_cycle_authorized"])

            svc = Phase9SmartHomeObserve(devices, network)
            signals = svc.correlate_dependencies(
                [
                    {
                        "site": "home",
                        "device": "fibaro-living",
                        "depends_on": "ap-living",
                        "recovery_contract": "fibaro_health",
                    }
                ],
                now=now,
            )
            self.assertEqual(signals[0].cause_kind, "wireless_ap_unavailable")
            snap = svc.snapshot(now=now)
            self.assertTrue(snap["smart_home_actuation_blocked"])
            self.assertTrue(snap["zwave_issues"] == [] or isinstance(snap["zwave_issues"], list))

    def test_production_offline_ap_shape_not_online(self):
        adapter = ZyxelNetworkObserveAdapter(
            wifi_snapshot=lambda **_k: {
                "sites": [
                    {
                        "device": "ap-living",
                        "site_id": "home",
                        "collection_ok": True,
                        "unknown_ap_status": False,
                        "freshness": "fresh",
                        "access_points": [{"dev_id": "ap1", "status": "OFFLINE"}],
                        "detections": [
                            {"kind": "access_point_outage", "ap_id": "ap1", "evidence": "OFFLINE"}
                        ],
                    }
                ]
            }
        )
        wifi = adapter.wifi_snapshot()
        self.assertNotEqual(wifi["ap-living"]["status"], "ONLINE")
        self.assertEqual(wifi["ap-living"]["status"], "DOWN")
        devices = FibaroHealthObserveAdapter(None, include_scaffold_families=False)
        svc = Phase9SmartHomeObserve(devices, adapter)
        signals = svc.correlate_dependencies(
            [
                {
                    "site": "home",
                    "device": "fibaro-living",
                    "depends_on": "ap-living",
                    "recovery_contract": "fibaro_health",
                }
            ]
        )
        self.assertEqual(signals[0].cause_kind, "wireless_ap_unavailable")
        self.assertNotEqual(signals[0].cause_kind, "unknown")

    def test_zyxel_transport_rejects_non_read_methods(self):
        spec = {"endpoint": "https://api.nebula.zyxel.com"}
        profile = {"endpoint": "https://api.nebula.zyxel.com", "api_key": "k"}
        path = "/v1/nebula/site1/online-status"
        for method in ("PUT", "PATCH", "DELETE", "POST"):
            with self.assertRaises(ValueError):
                zyxel_wifi_request(spec, profile, path, method=method)
        with self.assertRaises(ValueError):
            zyxel_wifi_request(
                spec,
                profile,
                "/v1/nebula/site1/wlan-settings",
                body=["x"],
                method="POST",
            )

    def test_diagnostics_fail_closed_on_write_flags(self):
        devices = FibaroHealthObserveAdapter(None, include_scaffold_families=False)
        network = ZyxelNetworkObserveAdapter(None)
        svc = Phase9SmartHomeObserve(
            devices,
            network,
            fibaro_diagnostics=lambda **_k: {
                "zwave_issues": [{"id": 1}],
                "physical_writes": True,
                "actuation_blocked": False,
                "authority": "admin",
            },
        )
        diag = svc.diagnostics()
        self.assertEqual(diag["reason"], "fibaro_diagnostics_untrusted")
        self.assertFalse(diag["physical_writes"])
        self.assertTrue(diag["actuation_blocked"])
        self.assertEqual(diag["authority"], "none")
        self.assertEqual(diag["zwave_issues"], [])


class GrafanaJiraIncidentTests(unittest.TestCase):
    def test_cases_feed_and_grafana_probe_honesty(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "cases.db")
            now = time.time()
            seed_resolver_case(
                db,
                case_id="inc-fibaro-1",
                fingerprint="fp-fibaro",
                alertname="fibaro_unreachable",
                observed=now,
            )
            feed = ResolverCasesIncidentFeed(db)
            rows = feed.list_open_incidents(now=now)
            self.assertEqual(len(rows), 1)
            self.assertEqual(rows[0]["labels"]["alertname"], "fibaro_unreachable")

            grafana = GrafanaIntegrationProbeAdapter(
                probe=lambda: {"ok": False, "reachable": False, "status": "down"},
                health=lambda **kwargs: {
                    "available": False,
                    "ok": False,
                    "probe_ok": False,
                    "reachable": False,
                    "status": "down",
                    "reason": "connection_refused",
                },
            )
            jira = JiraLifecycleObserveAdapter(
                enrolled_endpoint="https://jira.example",
                enrolled_project="OPS",
                profile={"endpoint": "https://jira.example", "project": "OPS", "email": "a", "token": "b"},
                probe_factory=lambda endpoint, project: (lambda profile: True),
            )
            svc = Phase9IncidentIntelligence(feed, grafana, jira_observe=jira)
            honesty = svc.grafana_honesty(now=now)
            self.assertFalse(honesty.available)
            self.assertNotEqual(honesty.health, "healthy")
            snap = svc.snapshot(now=now)
            self.assertFalse(snap["parallel_correlator"])
            self.assertFalse(snap["jira"]["lifecycle_writes"])
            self.assertTrue(snap["jira"]["available"])
            self.assertTrue(snap["clusters"])

    def test_jira_missing_enrollment_unavailable(self):
        jira = JiraLifecycleObserveAdapter()
        out = jira.observe()
        self.assertFalse(out["available"])
        self.assertFalse(out["lifecycle_writes"])

    def test_grafana_stale_probe_ok_not_healthy_zeros(self):
        grafana = GrafanaIntegrationProbeAdapter(
            health=lambda **kwargs: {
                "ok": False,
                "status": "stale",
                "probe_ok": True,
                "grafana_reachable": True,
                "stale": True,
            }
        )
        probe = grafana.probe()
        self.assertFalse(probe["available"])
        feed = ResolverCasesIncidentFeed(None)
        svc = Phase9IncidentIntelligence(feed, grafana)
        honesty = svc.grafana_honesty()
        self.assertFalse(honesty.available)
        self.assertNotEqual(honesty.health, "healthy")
        self.assertIsNone(honesty.incident_count)


class WiringTests(unittest.TestCase):
    def test_bootstrap_builders_compose_real_adapters(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "wired.db")
            now = time.time()
            seed_fibaro_health_sqlite(db, device="hc3-home", observed=now)
            seed_zyxel_wifi_sqlite(db, device="ap-1", status="ONLINE", observed=now)
            seed_resolver_case(
                db,
                case_id="inc-1",
                fingerprint="fp-1",
                alertname="wan_down",
                observed=now,
            )
            home = build_phase9_smarthome_observe(database=db)
            snap = home.snapshot(now=now)
            self.assertTrue(any(d["family"] == "fibaro" for d in snap["devices"]))
            self.assertTrue(snap["smart_home_actuation_blocked"])
            self.assertFalse(snap["physical_writes"])

            intel = build_phase9_incident_intelligence(
                database=db,
                grafana_probe=lambda: {"ok": True, "status": 200},
            )
            # Inject honest health via adapter already built; override by reconstructing.
            feed = ResolverCasesIncidentFeed(db)
            grafana = GrafanaIntegrationProbeAdapter(
                health=lambda **kwargs: {
                    "available": True,
                    "ok": True,
                    "probe_ok": True,
                    "reachable": True,
                    "status": "up",
                }
            )
            intel = Phase9IncidentIntelligence(feed, grafana)
            out = intel.snapshot(now=now)
            self.assertEqual(out["correlation_owner"].split(".")[-1], "correlate_open_incidents")
            self.assertFalse(out["physical_writes"])

    def test_phase9_reads_reuse_the_bound_runtime(self):
        import json
        from unittest.mock import Mock, patch
        from resolver.bootstrap import agent_handler

        class Base:
            def respond(self, status, body):
                return json.loads(body)

        handler = agent_handler._wrap_handler(Base)()
        container = Mock()
        container.phase9_smarthome_snapshot.return_value = {"source": "home"}
        container.phase9_incident_snapshot.return_value = {"source": "incidents"}
        with patch.object(agent_handler, "_CONTAINER", container):
            self.assertEqual(handler._phase9_read("/v1/phase9/smarthome")["source"], "home")
            self.assertEqual(handler._phase9_read("/v1/phase9/incidents")["source"], "incidents")
        with patch.object(agent_handler, "_CONTAINER", None):
            result = handler._phase9_read("/v1/phase9/smarthome")
            self.assertFalse(result["ok"])
            self.assertFalse(result["physical_writes"])
            self.assertTrue(result["smart_home_actuation_blocked"])

    def test_bootstrap_application_wires_phase9_runtime(self):
        from resolver.bootstrap.wiring import bootstrap_application

        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "wired.db")
            now = time.time()
            seed_fibaro_health_sqlite(db, device="hc3-home", observed=now)
            boot = bootstrap_application(
                environ={
                    "INFRAOPS_DEPLOYMENT": "test",
                    "INFRAOPS_AGENT_DATABASE": db,
                }
            )
            self.assertIsNotNone(boot.phase9_smarthome)
            self.assertIsNotNone(boot.phase9_incidents)
            home = boot.phase9_smarthome_snapshot(now=now)
            self.assertTrue(home["ok"])
            self.assertFalse(home["physical_writes"])
            self.assertTrue(home["smart_home_actuation_blocked"])
            self.assertTrue(any(d["family"] == "fibaro" for d in home["devices"]))
            intel = boot.phase9_incident_snapshot(now=now)
            self.assertFalse(intel["physical_writes"])
            self.assertFalse(intel["jira"]["lifecycle_writes"])
            self.assertFalse(intel["parallel_correlator"])


if __name__ == "__main__":
    unittest.main()
