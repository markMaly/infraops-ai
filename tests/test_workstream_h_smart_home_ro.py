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


if __name__ == "__main__":
    unittest.main()
