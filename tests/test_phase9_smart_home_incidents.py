"""JARVIS 3.0 Phase 9 — Smart Home + Incident READY slices (hermetic).

Honesty: IMPLEMENTED BUT NOT VERIFIED (no live/NUC/device acceptance).
Physical writes and smart-home actuation must remain blocked.
"""
from __future__ import annotations

import unittest
from typing import Any, Mapping

from resolver.application.use_cases.incident_intelligence import (
    Phase9IncidentIntelligence,
)
from resolver.application.use_cases.smart_home_observe import Phase9SmartHomeObserve
from resolver.domain.contracts.events import (
    project_incident_correlated,
    project_incident_rca_assessed,
    project_smarthome_battery,
    project_smarthome_dependency,
    project_smarthome_health,
)
from resolver.domain.contracts.incident_ops import (
    CORRELATION_OWNER,
    CausalRCARead,
    GrafanaIncidentHonesty,
)
from resolver.domain.contracts.smarthome import (
    SmartHomeDeviceSnapshot,
    SmartHomeFamilyHonesty,
    family_honesty_matrix,
    new_device_snapshot_id,
)
from resolver.domain.incidents.grafana_honesty import grafana_honesty_from_probe
from resolver.infrastructure.adapters.incidents.in_memory import (
    InMemoryGrafanaProbe,
    InMemoryIncidentFeed,
)
from resolver.infrastructure.adapters.smarthome.in_memory import (
    InMemoryNetworkObserve,
    InMemorySmartHomeObserve,
    RecordingEventPublisher,
    fibaro_observe_double,
    scaffold_family_double,
)
from resolver.infrastructure_assistant import ground_answer
from resolver.intelligent_discovery import smart_home_actuation_blocked


class IncidentContractTests(unittest.TestCase):
    def test_causal_rca_requires_cause_layer_and_blocks_invented(self):
        with self.assertRaises(ValueError):
            CausalRCARead(
                id="rca_1",
                incident_id="inc_1",
                cause="",
                layer="network",
                hypothesis="dns_path_failure",
                claim_kind="hypothesis",
            )
        with self.assertRaises(ValueError):
            CausalRCARead(
                id="rca_ok",
                incident_id="inc_1",
                cause="dns_path_failure",
                layer="network",
                hypothesis="dns_path_failure",
                claim_kind="confirmed",
                evidence_ids=(),
            )
        with self.assertRaises(ValueError):
            CausalRCARead(
                id="rca_bad",
                incident_id="inc_1",
                cause="dns_path_failure",
                layer="network",
                hypothesis="dns_path_failure",
                claim_kind="hypothesis",
                invented_data=True,
            )

    def test_grafana_down_cannot_be_healthy_zeros(self):
        with self.assertRaises(ValueError):
            GrafanaIncidentHonesty(
                id="gih_1",
                health="healthy",
                available=False,
                incident_count=0,
                reason="should_fail",
            )
        honest = grafana_honesty_from_probe(
            {"available": False, "reachable": False, "status": "down", "reason": "timeout"},
            incident_count=0,
        )
        self.assertFalse(honest.available)
        self.assertNotEqual(honest.health, "healthy")
        self.assertIsNone(honest.incident_count)
        self.assertFalse(honest.healthy_zeros_fabricated)


class IncidentIntelligenceTests(unittest.TestCase):
    def test_correlate_uses_single_owner_and_publishes_eda(self):
        feed = InMemoryIncidentFeed(
            [
                {
                    "id": "inc-a",
                    "fingerprint": "fp-wan",
                    "state": "firing",
                    "summary": "WAN down",
                    "labels": {"alertname": "wan_down"},
                },
                {
                    "id": "inc-b",
                    "fingerprint": "fp-wan",
                    "state": "firing",
                    "summary": "DNS cascade",
                    "labels": {"alertname": "dns_failure"},
                },
            ]
        )
        grafana = InMemoryGrafanaProbe()
        pub = RecordingEventPublisher()
        svc = Phase9IncidentIntelligence(feed, grafana, publisher=pub)
        self.assertEqual(svc.correlation_owner, CORRELATION_OWNER)
        clusters = svc.correlate(now=1_700_000_000.0)
        self.assertTrue(clusters)
        self.assertFalse(any(c.parallel_correlator for c in clusters))
        self.assertTrue(any(e.get("type") == "incident.correlated" for e in pub.events))
        snap = svc.snapshot(now=1_700_000_000.0)
        self.assertEqual(snap["correlation_owner"], CORRELATION_OWNER)
        self.assertFalse(snap["parallel_correlator"])
        self.assertFalse(snap["physical_writes"])

    def test_rca_read_returns_cause_and_layer(self):
        feed = InMemoryIncidentFeed()
        grafana = InMemoryGrafanaProbe()
        pub = RecordingEventPublisher()
        svc = Phase9IncidentIntelligence(feed, grafana, publisher=pub)
        reads = svc.rca_read(
            "inc-wan-1",
            {
                "wan_recovery": {"status": "primary_path_failed_backup_observed_healthy"},
                "evidence_ids": ["ev-wan-1", "ev-probe-2"],
                "monitoring_evidence": [],
                "log_evidence": {},
                "metric_evidence": {},
                "root_cause_candidates": [],
                "similar_incidents": [],
                "verified_repairs": [],
            },
            drift=[],
            recurrence=False,
            now=1_700_000_000.0,
        )
        self.assertTrue(reads)
        top = reads[0]
        self.assertTrue(top.cause)
        self.assertTrue(top.layer)
        self.assertNotEqual(top.layer, "")
        self.assertEqual(top.authority, "none")
        self.assertFalse(top.physical_writes)
        self.assertTrue(any(e.get("type") == "incident.rca_assessed" for e in pub.events))
        rca_event = next(e for e in pub.events if e.get("type") == "incident.rca_assessed")
        self.assertEqual(rca_event["payload"]["cause"], top.cause)
        self.assertEqual(rca_event["payload"]["layer"], top.layer)

    def test_grafana_down_honesty_in_service(self):
        feed = InMemoryIncidentFeed()
        grafana = InMemoryGrafanaProbe()
        grafana.set_down(reason="connection_refused")
        svc = Phase9IncidentIntelligence(feed, grafana)
        honesty = svc.grafana_honesty()
        self.assertFalse(honesty.available)
        self.assertNotEqual(honesty.health, "healthy")
        # Must not report fabricated healthy zero incidents.
        self.assertNotEqual(
            (honesty.health, honesty.incident_count),
            ("healthy", 0),
        )


class SmartHomeContractTests(unittest.TestCase):
    def test_actuation_blocked_and_scaffold_honesty(self):
        with self.assertRaises(ValueError):
            SmartHomeDeviceSnapshot(
                id=new_device_snapshot_id(),
                family="hue",
                device_id="hue-1",
                status="online",
                availability="observed",
                adapter_status="observe_adapter",
                live_adapter=True,
                actuation_blocked=True,
            )
        with self.assertRaises(ValueError):
            SmartHomeDeviceSnapshot(
                id=new_device_snapshot_id(),
                family="fibaro",
                device_id="fibaro-1",
                status="online",
                availability="enrolled",
                adapter_status="observe_adapter",
                live_adapter=True,
                actuation_blocked=False,
            )
        with self.assertRaises(ValueError):
            SmartHomeFamilyHonesty(
                family="nuki",
                adapter_status="scaffold",
                availability="scaffold",
                live_adapter=True,
            )

    def test_family_honesty_matrix(self):
        missing = {r.family: r for r in family_honesty_matrix()}
        self.assertFalse(missing["fibaro"].live_adapter)
        self.assertEqual(missing["fibaro"].adapter_status, "unavailable")
        self.assertEqual(missing["fibaro"].availability, "unavailable")
        rows = family_honesty_matrix(fibaro_enrolled=True, fibaro_live=True)
        by_family = {r.family: r for r in rows}
        self.assertTrue(by_family["fibaro"].live_adapter)
        self.assertEqual(by_family["fibaro"].adapter_status, "observe_adapter")
        for fam in ("hue", "nanoleaf", "tapo", "nuki", "homebridge"):
            self.assertIn(fam, by_family)
            self.assertFalse(by_family[fam].live_adapter)
            self.assertEqual(by_family[fam].adapter_status, "scaffold")
            self.assertTrue(by_family[fam].actuation_blocked)
            self.assertTrue(by_family[fam].locks_cameras_blocked)
            self.assertEqual(by_family[fam].writes, "unsupported")


class SmartHomeObserveTests(unittest.TestCase):
    def test_observe_fibaro_double_and_scaffold_families(self):
        devices = InMemorySmartHomeObserve(
            [
                fibaro_observe_double("fibaro-hc3", now=1.0),
                scaffold_family_double("hue", "hue-bridge-1", now=1.0),
                scaffold_family_double("nuki", "nuki-front", now=1.0),
            ]
        )
        network = InMemoryNetworkObserve()
        pub = RecordingEventPublisher()
        svc = Phase9SmartHomeObserve(devices, network, publisher=pub)
        rows = svc.observe_devices(now=1.0)
        self.assertEqual(len(rows), 3)
        fibaro = next(r for r in rows if r.family == "fibaro")
        self.assertTrue(fibaro.live_adapter)
        self.assertTrue(fibaro.actuation_blocked)
        hue = next(r for r in rows if r.family == "hue")
        self.assertFalse(hue.live_adapter)
        self.assertEqual(hue.availability, "scaffold")
        self.assertTrue(all(smart_home_actuation_blocked(r.family) for r in rows))
        self.assertTrue(any(e.get("type") == "smarthome.health_observed" for e in pub.events))
        self.assertTrue(any(e.get("type") == "smarthome.battery_observed" for e in pub.events))
        snap = svc.snapshot(now=1.0)
        self.assertTrue(snap["smart_home_actuation_blocked"])
        self.assertFalse(snap["physical_writes"])

    def test_dependency_correlate_or_unknown(self):
        devices = InMemorySmartHomeObserve([fibaro_observe_double("fibaro-living")])
        network = InMemoryNetworkObserve()
        network.set_ap("ap-living", "DOWN")
        pub = RecordingEventPublisher()
        svc = Phase9SmartHomeObserve(
            devices,
            network,
            publisher=pub,
            integrations=[{"integration": "fibaro", "device": "fibaro-living", "status": "ok"}],
        )
        enrollment = [
            {
                "site": "home",
                "device": "fibaro-living",
                "depends_on": "ap-living",
                "recovery_contract": "fibaro_health",
            }
        ]
        signals = svc.correlate_dependencies(enrollment, now=2.0)
        self.assertEqual(len(signals), 1)
        self.assertEqual(signals[0].cause_kind, "wireless_ap_unavailable")
        self.assertTrue(signals[0].evidence_ids)
        self.assertFalse(signals[0].automatic_device_restart)

        # No AP evidence → unknown
        network2 = InMemoryNetworkObserve()
        svc2 = Phase9SmartHomeObserve(devices, network2)
        unknown = svc2.correlate_dependencies(enrollment, now=2.0)
        self.assertEqual(unknown[0].cause_kind, "unknown")
        self.assertEqual(unknown[0].evidence_ids, ())


class AssistantGroundingTests(unittest.TestCase):
    def test_ground_answer_claim_kinds_and_refuse_actuation(self):
        answer = ground_answer(
            "What is the status of fibaro hub?",
            inventory={
                "assets": [
                    {
                        "hostname": "fibaro-hc3",
                        "target_id": "fibaro",
                        "device_class": "smarthome",
                        "link_type": "lan",
                        "status": "observed",
                        "observed": 1.0,
                    }
                ]
            },
            incidents=[
                {
                    "id": "inc-1",
                    "state": "firing",
                    "labels": {"alertname": "fibaro_unreachable"},
                }
            ],
            telemetry={"wan": {"status": "ok", "observed": 1.0}},
        )
        kinds = {c["kind"] for c in answer["claims"]}
        self.assertTrue(kinds <= {"confirmed", "hypothesis", "unknown"})
        self.assertIn("confirmed", kinds)
        self.assertFalse(answer["smart_home_auto_act"])
        self.assertEqual(answer["authority"], "none")
        self.assertFalse(answer["physical_writes"])
        self.assertTrue(
            any("actuation" in c["text"].lower() for c in answer["claims"] if c["kind"] == "confirmed")
        )


class EventProjectorTests(unittest.TestCase):
    def test_persisted_event_source_identifiers_are_stable(self):
        for project, payload in (
            (project_incident_correlated, {}),
            (project_incident_rca_assessed, {"cause": "failure", "layer": "network"}),
        ):
            self.assertEqual(project(payload, now=1)["source"], "phase9_incident_intelligence")
        for project in (project_smarthome_health, project_smarthome_battery, project_smarthome_dependency):
            self.assertEqual(project({}, now=1)["source"], "phase9_smarthome_observe")

    def test_projectors_authority_none(self):
        correlated = project_incident_correlated(
            {
                "cluster_id": "icl_1",
                "fingerprint": "fp",
                "root_incident_id": "inc-a",
                "member_ids": ["inc-a"],
                "classification": "root",
                "correlation_owner": CORRELATION_OWNER,
            }
        )
        self.assertIsNotNone(correlated)
        assert correlated is not None
        self.assertEqual(correlated["type"], "incident.correlated")
        self.assertEqual(correlated["authority"], "none")

        rca = project_incident_rca_assessed(
            {
                "rca_id": "rca_1",
                "incident_id": "inc-a",
                "cause": "primary_wan_failure",
                "layer": "network",
                "claim_kind": "hypothesis",
                "evidence_ids": ["ev-1"],
                "confirmed": False,
            }
        )
        self.assertIsNotNone(rca)
        assert rca is not None
        self.assertEqual(rca["payload"]["cause"], "primary_wan_failure")
        self.assertEqual(rca["payload"]["layer"], "network")

        # Stamp-only (missing cause/layer) refused.
        self.assertIsNone(
            project_incident_rca_assessed({"incident_id": "inc-a", "claim_kind": "hypothesis"})
        )

        health = project_smarthome_health(
            {
                "device_id": "fibaro-1",
                "family": "fibaro",
                "status": "online",
                "availability": "enrolled",
                "adapter_status": "observe_adapter",
            }
        )
        self.assertIsNotNone(health)
        assert health is not None
        self.assertEqual(health["type"], "smarthome.health_observed")
        self.assertTrue(health["payload"]["actuation_blocked"])

        dep = project_smarthome_dependency(
            {
                "signal_id": "shdep_1",
                "site": "home",
                "device_id": "fibaro-1",
                "depends_on": "ap-1",
                "cause_kind": "unknown",
                "evidence_ids": [],
            }
        )
        self.assertIsNotNone(dep)
        assert dep is not None
        self.assertFalse(dep["payload"]["automatic_device_restart"])


if __name__ == "__main__":
    unittest.main()
