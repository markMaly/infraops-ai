"""JARVIS 3.0 Phase 5 — Network Intelligence hermetic tests (fail-closed)."""
from __future__ import annotations

import os
import tempfile
import unittest
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping

from resolver.application.use_cases.network_intelligence import (
    NetworkIntelligenceService,
    network_feature_honesty,
)
from resolver.domain.contracts.network_intelligence import (
    INTEGRATION_SURFACES,
    NETWORK_SCHEMA_VERSION,
    DriftPropertyAdvisory,
    HiddenProblemSurface,
    NetworkNode,
    TopologyComposeResult,
    WanPolicyAdvisory,
    dependency_blocked_statuses,
)
from resolver.infrastructure.adapters.network_integration import (
    EvidenceMemoryNetworkAdapter,
    EvidenceTwinNetworkAdapter,
    InMemoryNetworkMemoryFacts,
    SimpleNetworkTwinGraph,
    UnavailableMemoryNetworkAdapter,
    UnavailableTwinNetworkAdapter,
)
from resolver.infrastructure.persistence.event_store import SqliteEventStore


@dataclass
class _CountingMutateProbe:
    calls: list[Mapping[str, Any]] = field(default_factory=list)

    def mutate_v10(self, **kwargs: Any) -> Mapping[str, Any]:
        self.calls.append(dict(kwargs))
        raise RuntimeError("multiwan_v10_mutate_forbidden")


@dataclass
class _CountingRestoreProbe:
    calls: list[Mapping[str, Any]] = field(default_factory=list)

    def restore_full_config(self, **kwargs: Any) -> Mapping[str, Any]:
        self.calls.append(dict(kwargs))
        raise RuntimeError("full_config_restore_forbidden")


def _attach_hermetic_safety_probes(service: NetworkIntelligenceService):
    """Test-only probes — kept out of production application modules."""
    mutate = _CountingMutateProbe()
    restore = _CountingRestoreProbe()
    service._multiwan = mutate
    service._restore = restore
    return mutate, restore


def _sample_twin_graph() -> SimpleNetworkTwinGraph:
    g = SimpleNetworkTwinGraph()
    g.add_node("asset_starlink", aliases=("starlink", "starlink_primary"))
    g.add_node("asset_ccr2004", aliases=("ccr2004",))
    g.add_node("asset_crs310", aliases=("crs310",))
    g.add_node("asset_dns", aliases=("technitium", "dns"))
    g.add_node("asset_plex", aliases=("plex",))
    # WAN → edge → DNS → plex (impact parent→child)
    g.add_edge("asset_starlink", "asset_ccr2004")
    g.add_edge("asset_ccr2004", "asset_crs310")
    g.add_edge("asset_ccr2004", "asset_dns")
    g.add_edge("asset_dns", "asset_plex")
    return g


def _sites_enrollment():
    return [
        {
            "site_id": "bernolakovo",
            "display_name": "Bernolákovo",
            "role": "primary",
            "cidr_hints": ["10.0.0.0/24"],
        },
        {
            "site_id": "malachov",
            "display_name": "Malachov",
            "role": "secondary",
            "cidr_hints": ["10.1.0.0/24"],
        },
    ]


def _drift_enrollment():
    return [
        {
            "device": "ccr2004",
            "property_id": "dns_servers",
            "kind": "dns",
            "reversible": True,
            "fenced": True,
            "accepted": True,
        },
        {
            "device": "ccr2004",
            "property_id": "fw_wan_in",
            "kind": "firewall_rule",
            "reversible": True,
            "fenced": True,
            "accepted": True,
        },
    ]


class Phase5ContractTests(unittest.TestCase):
    def test_wan_advisory_rejects_v10_overwrite_flag(self):
        with self.assertRaises(ValueError):
            WanPolicyAdvisory(
                preferred_wan="starlink",
                failover_wan="teltonika",
                active_wan=None,
                policy_source="enrollment",
                overwrites_multiwan_v10=True,
            )

    def test_drift_rejects_full_config_overwrite(self):
        with self.assertRaises(ValueError):
            DriftPropertyAdvisory(
                device="ccr2004",
                property_id="dns_servers",
                kind="dns",
                observed="1.1.1.1",
                approved="8.8.8.8",
                full_config_overwrite=True,
            )

    def test_drift_rejects_automatic_restore(self):
        with self.assertRaises(ValueError):
            DriftPropertyAdvisory(
                device="ccr2004",
                property_id="dns_servers",
                kind="dns",
                observed="1.1.1.1",
                approved="8.8.8.8",
                automatic_restore=True,
            )

    def test_hidden_unavailable_must_not_carry_problems(self):
        with self.assertRaises(ValueError):
            HiddenProblemSurface(
                status="grafana_unavailable",
                problems=({"kind": "x"},),
                fabricated=False,
            )

    def test_topology_rejects_invented_nodes(self):
        with self.assertRaises(ValueError):
            NetworkNode(identity="dev1", invented_data=True)

    def test_unwired_integration_surfaces_are_unavailable(self):
        statuses = dependency_blocked_statuses(now=100.0)
        self.assertEqual(len(statuses), len(INTEGRATION_SURFACES))
        for row in statuses:
            self.assertEqual(row.readiness, "unavailable")
            self.assertEqual(row.authority, "none")


class Phase5NetworkIntelligenceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="infraops-p5-net-")
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "events.sqlite"
        self.db.touch()
        os.chmod(self.db, 0o600)
        self.store = SqliteEventStore(self.db)
        self.svc = NetworkIntelligenceService(event_store=self.store)
        self.mutate, self.restore = _attach_hermetic_safety_probes(self.svc)

    def test_wan_brief_no_v10_mutate(self):
        brief = self.svc.wan_brief(
            enrollment=[
                {
                    "id": "starlink_primary",
                    "role": "primary",
                    "wan_health_id": "starlink",
                    "interface": "ether1",
                    "marks": ["0x1"],
                },
                {
                    "id": "teltonika_backup",
                    "role": "backup",
                    "wan_health_id": "teltonika",
                    "interface": "ether2",
                    "marks": ["0x2"],
                },
            ],
            probes={"probes": [{"name": "starlink", "ok": True, "latency": 30}]},
            now=1_700_000_000.0,
        )
        self.assertEqual(brief.feature, "JI-06")
        self.assertIs(brief.overwrites_multiwan_v10, False)
        self.assertIs(brief.execution_authorization, False)
        self.assertEqual(brief.authority, "none")
        self.assertFalse(brief.invented_data)
        self.assertEqual(brief.schema_version, NETWORK_SCHEMA_VERSION)
        self.svc.assert_no_multiwan_mutate()
        self.assertEqual(self.mutate.calls, [])

    def test_drift_property_level_never_restores(self):
        advisories = self.svc.drift_advisories(
            enrollment=_drift_enrollment(),
            observed={"dns_servers": "1.1.1.1", "fw_wan_in": "drop"},
            approved={"dns_servers": "8.8.8.8", "fw_wan_in": "accept"},
            now=1_700_000_100.0,
        )
        self.assertGreaterEqual(len(advisories), 1)
        for adv in advisories:
            self.assertEqual(adv.feature, "JI-07")
            self.assertIs(adv.full_config_overwrite, False)
            self.assertIs(adv.automatic_restore, False)
            self.assertEqual(adv.authority, "none")
            self.assertIs(adv.execution_authorization, False)
        # High-impact firewall stays blocked; dns demoted to advisory.
        actions = {a.property_id: a.action for a in advisories}
        self.assertEqual(actions.get("fw_wan_in"), "blocked")
        self.assertEqual(actions.get("dns_servers"), "advisory")
        self.svc.assert_no_full_config_restore()
        self.assertEqual(self.restore.calls, [])

    def test_hidden_grafana_down_not_healthy_zeros(self):
        surface = self.svc.hidden_problems(
            grafana_available=False,
            collector_available=True,
            snapshot={"problems": [{"kind": "should_not_appear"}], "status": "ok"},
            now=1_700_000_200.0,
        )
        self.assertEqual(surface.feature, "JI-08")
        self.assertEqual(surface.status, "grafana_unavailable")
        self.assertEqual(surface.problems, ())
        self.assertIs(surface.fabricated, False)
        self.assertEqual(surface.authority, "none")

    def test_hidden_collector_unavailable(self):
        surface = self.svc.hidden_problems(
            grafana_available=True,
            collector_available=False,
            now=1_700_000_210.0,
        )
        self.assertEqual(surface.status, "collector_unavailable")
        self.assertEqual(surface.problems, ())

    def test_invent_refuse_topology(self):
        missing = self.svc.compose_topology(
            sites=_sites_enrollment()[:1],  # only bernolakovo
            observations=None,
            now=1_700_000_300.0,
        )
        self.assertEqual(missing.status, "unavailable")
        self.assertIn("malachov", missing.missing_sites)
        self.assertEqual(missing.nodes, ())
        self.assertIs(missing.invented_data, False)

        composed = self.svc.compose_topology(
            sites=_sites_enrollment(),
            observations=[
                {
                    "identity": "ccr2004",
                    "site_id": "bernolakovo",
                    "kind": "router",
                    "status": "observed",
                    "enrolled": True,
                    "link_source": "ccr2004",
                    "link_target": "crs310",
                    "link_type": "wired",
                },
                {
                    "identity": "ghost",
                    "site_id": "bernolakovo",
                    "kind": "router",
                    "status": "observed",
                    "invented_data": True,  # must be refused
                },
                {
                    "identity": "unknown-site-box",
                    "site_id": "atlantis",
                    "kind": "switch",
                    "status": "observed",
                },
            ],
            now=1_700_000_310.0,
        )
        ids = {n.identity for n in composed.nodes}
        self.assertIn("ccr2004", ids)
        self.assertNotIn("ghost", ids)
        # Unknown site stripped, node may still appear without site.
        atlantis = [n for n in composed.nodes if n.identity == "unknown-site-box"]
        self.assertEqual(len(atlantis), 1)
        self.assertIsNone(atlantis[0].site_id)
        self.assertEqual(composed.status, "ok")
        self.assertEqual(len(composed.links), 1)

    def test_eda_projection_append_and_iter_since_rebuild(self):
        result = self.svc.project_and_rebuild(
            events=[
                {
                    "type": "network.collector_observation",
                    "subject": "snmp:ccr2004",
                    "idempotency_key": "p5-obs-1",
                    "payload": {"ok": True},
                },
                {
                    "type": "wan.health_observation",
                    "subject": "starlink",
                    "idempotency_key": "p5-wan-1",
                    "payload": {"ok": True},
                },
                {
                    "type": "drift.observe",
                    "subject": "ccr2004:dns",
                    "idempotency_key": "p5-drift-1",
                    "payload": {"changed": True},
                },
                {
                    "type": "incident.evidence_pack",  # not a network type — skipped
                    "subject": "x",
                    "payload": {},
                },
            ],
            now=1_700_000_400.0,
        )
        self.assertTrue(result["ok"])
        self.assertEqual(result["appended"], 3)
        self.assertEqual(result["rebuilt"], 3)
        self.assertIs(result["execution_authorization"], False)
        # Idempotent re-append
        again = self.svc.project_and_rebuild(
            events=[
                {
                    "type": "network.collector_observation",
                    "subject": "snmp:ccr2004",
                    "idempotency_key": "p5-obs-1",
                    "payload": {"ok": True},
                }
            ],
            now=1_700_000_401.0,
        )
        self.assertEqual(again["appended"], 1)  # duplicate counted
        self.assertEqual(again["rebuilt"], 3)

    def test_snapshot_authority_fail_closed(self):
        snap = self.svc.snapshot(
            sites=_sites_enrollment(),
            observations=[
                {
                    "identity": "ccr2004",
                    "site_id": "bernolakovo",
                    "kind": "router",
                    "status": "observed",
                    "enrolled": True,
                }
            ],
            wan_enrollment=[
                {
                    "id": "starlink_primary",
                    "role": "primary",
                    "wan_health_id": "starlink",
                    "interface": "ether1",
                    "marks": ["0x1"],
                }
            ],
            drift_enrollment=_drift_enrollment(),
            drift_observed={"dns_servers": "1.1.1.1"},
            drift_approved={"dns_servers": "8.8.8.8"},
            grafana_available=True,
            collector_available=True,
            hidden_snapshot={
                "status": "ok",
                "problems": [],
                "missing_monitoring_proposals": [],
                "fabricated": False,
            },
            now=1_700_000_500.0,
        )
        self.assertEqual(snap.authority, "none")
        self.assertIs(snap.execution_authorization, False)
        self.assertIs(snap.overwrites_multiwan_v10, False)
        self.assertIs(snap.physical_writes, False)
        self.assertGreaterEqual(snap.projected_event_count, 1)
        self.assertTrue(all(s.readiness == "unavailable" for s in snap.dependency_surfaces))
        self.svc.assert_no_multiwan_mutate()
        self.svc.assert_no_full_config_restore()

    def test_unwired_twin_memory_honest_unavailable(self):
        twin = UnavailableTwinNetworkAdapter()
        memory = UnavailableMemoryNetworkAdapter()
        self.assertEqual(twin.path_loss_context(wan_path="starlink").readiness, "unavailable")
        self.assertEqual(twin.cascade_wan_context(origin="x").readiness, "unavailable")
        self.assertEqual(
            memory.drift_recurrence(device="ccr2004", property_id="dns").readiness,
            "unavailable",
        )
        self.assertEqual(
            memory.wan_incident_history(fingerprint="fp").readiness, "unavailable"
        )
        unwired = NetworkIntelligenceService()
        self.assertEqual(unwired.wan_path_loss(wan_path="starlink").readiness, "unavailable")
        self.assertEqual(
            unwired.historical_wan_incidents(fingerprint="fp").readiness, "unavailable"
        )

    def test_honesty_matrix(self):
        honesty = network_feature_honesty()
        self.assertEqual(honesty["multiwan_v10_overwrite"], "FORBIDDEN")
        self.assertEqual(honesty["network_mutations"], "DISABLED")
        self.assertEqual(honesty["twin_path_loss_sim"], "IMPLEMENTED BUT NOT VERIFIED")
        self.assertEqual(honesty["memory_drift_recurrence"], "IMPLEMENTED BUT NOT VERIFIED")
        self.assertEqual(honesty["int002_network_twin_memory"], "IMPLEMENTED BUT NOT VERIFIED")
        self.assertEqual(honesty["phase5_overall"], "PARTIAL")
        self.assertEqual(honesty["physical_execution"], "DISABLED")


class Phase5Int002IntegrationTests(unittest.TestCase):
    """INT-002 — real adapters when twin/memory contracts are satisfied."""

    def setUp(self):
        self.graph = _sample_twin_graph()
        self.twin = EvidenceTwinNetworkAdapter(self.graph)
        facts = InMemoryNetworkMemoryFacts()
        facts.incidents_by_fp["fp-wan-down"] = [
            {
                "incident_id": "inc_wan_1",
                "fingerprint": "fp-wan-down",
                "status": "closed",
                "summary": "starlink path loss",
            }
        ]
        facts.rca_by_incident["inc_wan_1"] = [
            {
                "hypothesis": "upstream wan flap",
                "evidence_ids": ["ev_1"],
                "confidence": 0.7,
            }
        ]
        facts.drift_by_key["ccr2004:dns_servers"] = [
            {"observed_at": 1.0, "observed": "1.1.1.1", "approved": "8.8.8.8"},
            {"observed_at": 2.0, "observed": "1.0.0.1", "approved": "8.8.8.8"},
        ]
        facts.correlations_by_key["ccr2004:dns_servers"] = [
            {"relation": "recurs", "support_count": 2, "left_key": "inc_a", "right_key": "inc_b"}
        ]
        self.memory = EvidenceMemoryNetworkAdapter(facts)
        self.svc = NetworkIntelligenceService(twin=self.twin, memory=self.memory)

    def test_wan_path_loss_from_twin_graph(self):
        result = self.svc.wan_path_loss(wan_path="starlink", now=10.0)
        self.assertEqual(result.origin_asset_id, "asset_starlink")
        self.assertIn("asset_plex", result.affected_asset_ids)
        self.assertGreaterEqual(result.cascading_depth, 1)
        self.assertIn(result.readiness, ("ready", "partial"))
        self.assertTrue(result.simulation_only)
        self.assertFalse(result.physical_writes)
        self.assertFalse(result.execution_authorization)

    def test_cross_device_cascade(self):
        result = self.svc.cross_device_cascade(origin="ccr2004", now=11.0)
        self.assertEqual(result.origin_asset_id, "asset_ccr2004")
        self.assertIn("asset_dns", result.affected_asset_ids)
        self.assertTrue(result.simulation_only)
        self.assertEqual(result.authority, "none")

    def test_historical_wan_incidents_from_memory(self):
        result = self.svc.historical_wan_incidents(fingerprint="fp-wan-down", now=12.0)
        self.assertEqual(result.readiness, "ready")
        self.assertEqual(len(result.incidents), 1)
        self.assertIn("rca", result.incidents[0])
        self.assertFalse(result.invented_data)

    def test_config_drift_recurrence_from_memory(self):
        result = self.svc.config_drift_recurrence(
            device="ccr2004", property_id="dns_servers", now=13.0
        )
        self.assertEqual(result.readiness, "ready")
        self.assertGreaterEqual(result.support_count, 2)
        self.assertFalse(result.invented_data)

    def test_network_dependency_rca(self):
        result = self.svc.network_dependency_rca(
            incident_id="inc_net_1",
            symptom_asset_ids=("asset_dns", "asset_plex"),
            unhealthy_asset_ids=("asset_ccr2004",),
            now=14.0,
        )
        self.assertIn(result.readiness, ("ready", "partial"))
        self.assertGreaterEqual(len(result.hypotheses), 1)
        roots = {h["root_asset_id"] for h in result.hypotheses}
        self.assertTrue("asset_ccr2004" in roots or "asset_starlink" in roots)
        self.assertFalse(result.physical_writes)

    def test_dependency_surfaces_ready_when_wired(self):
        surfaces = {s.surface: s.readiness for s in self.svc.dependency_surfaces(now=15.0)}
        self.assertEqual(surfaces["twin_path_loss_sim"], "ready")
        self.assertEqual(surfaces["twin_cascade_wan_context"], "ready")
        self.assertEqual(surfaces["network_dependency_rca"], "ready")
        self.assertEqual(surfaces["memory_drift_recurrence"], "ready")
        self.assertEqual(surfaces["memory_wan_incident_retrieve"], "ready")

    def test_missing_wan_path_stays_unavailable(self):
        result = self.svc.wan_path_loss(wan_path="atlantis-wan", now=16.0)
        self.assertEqual(result.readiness, "unavailable")
        self.assertEqual(result.affected_asset_ids, ())


class Phase5ComposeEdgeTests(unittest.TestCase):
    def test_empty_topology_result_contract(self):
        result = TopologyComposeResult(
            sites=("bernolakovo", "malachov"),
            nodes=(),
            links=(),
            missing_sites=(),
            status="unknown",
            reason="no_observed_nodes",
            observed_at=1.0,
        )
        self.assertEqual(result.feature, "JI-02")
        self.assertEqual(result.authority, "none")


if __name__ == "__main__":
    unittest.main()
