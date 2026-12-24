"""Adversarial honesty remedia — DT-H1/H2/H3 and IH-03/04.

Incomplete / stale / fabricated topology evidence must not be upgraded.
Enrollment must not invent healthy. Healthy requires observed confidence.
"""
from __future__ import annotations

import time
import unittest
from typing import Any, Mapping

from resolver.application.use_cases.digital_twin_platform import DigitalTwinPlatform
from resolver.application.use_cases.twin_predictive_adapters import (
    TwinPredictiveAdapter,
    assert_no_fabricated_twin_forecast,
)
from resolver.domain.contracts.twin import TwinAssetState
from resolver.domain.twin.graph import build_live_dependency_graph
from resolver.domain.twin.reconciliation import physical_link_from_neighbor
from resolver.domain.twin.registry import UnifiedAssetRegistry
from resolver.infrastructure.twin.discovery_bridge import DiscoveryBridge


class _EdgeTopology:
    def __init__(
        self, edges: list[Mapping[str, Any]], nodes: list[Any] | None = None
    ) -> None:
        self._edges = edges
        self._nodes = nodes or ["crs328-core", "ccr2004-edge"]

    def snapshot(self, *, now: float | None = None) -> Mapping[str, Any]:
        return {"nodes": list(self._nodes), "edges": list(self._edges)}


class _EnrolledDiscovery:
    def discover(self, *, now: float | None = None) -> list[Mapping[str, Any]]:
        stamp = now or time.time()
        return [
            {
                "id": "enrolled_dev",
                "adapter_id": "enrolled_dev",
                "hostname": "enrolled-dev",
                "device_class": "unknown",
                "status": "enrolled",
                "confidence_class": "observed",
                "observed": stamp,
            }
        ]


class TwinHonestyAuditRemediaTests(unittest.TestCase):
    def test_h1_zero_cascade_must_not_be_available(self):
        twin = DigitalTwinPlatform()
        adapter = TwinPredictiveAdapter(twin=twin)
        result = adapter.topology_cascade_forecast("starlink", scope="connectivity", now=10.0)
        self.assertEqual(result.status, "unavailable")
        self.assertIsNone(result.forecast)
        self.assertIsNone(result.confidence)
        self.assertIn("cascade evidence missing", result.reason)
        assert_no_fabricated_twin_forecast(result)

    def test_h1_enrolled_cascade_with_dependents_still_available(self):
        twin = DigitalTwinPlatform(
            enrolled_dependencies={
                "plex": ["qnap_ts673a"],
                "qnap_ts673a": ["mikrotik_crs328"],
                "mikrotik_crs328": ["mikrotik_ccr2004"],
            }
        )
        adapter = TwinPredictiveAdapter(twin=twin)
        result = adapter.topology_cascade_forecast("mikrotik_ccr2004", now=11.0)
        self.assertEqual(result.status, "available")
        assert result.forecast is not None
        self.assertGreaterEqual(result.forecast["cascading_depth"], 1)
        self.assertGreaterEqual(len(result.forecast["dependent_asset_ids"]), 1)
        assert_no_fabricated_twin_forecast(result)

    def test_h2_missing_edge_confidence_is_unknown(self):
        now = time.time()
        platform = DigitalTwinPlatform(
            topology=_EdgeTopology(
                [
                    {
                        "kind": "neighbor",
                        "source": "crs328-core",
                        "target": "ccr2004-edge",
                        "protocols": ["lldp"],
                        "last_seen": now,
                    }
                ]
            )
        )
        platform.ingest_topology(now=now)
        links = platform.registry.links()
        self.assertTrue(links)
        self.assertEqual(links[0].confidence, "unknown")
        self.assertFalse(links[0].physical_attachment_verified)

    def test_h3_stale_last_seen_is_age_downgraded(self):
        now = 1_000_000_000.0
        platform = DigitalTwinPlatform(
            topology=_EdgeTopology(
                [
                    {
                        "kind": "neighbor",
                        "source": "crs328-core",
                        "target": "ccr2004-edge",
                        "confidence": "reciprocal",
                        "protocols": ["lldp"],
                        "last_seen": 1.0,
                    }
                ]
            )
        )
        platform.ingest_topology(now=now)
        links = platform.registry.links()
        self.assertTrue(links)
        # Mapping edges do not trust caller last_seen as observation.
        self.assertEqual(links[0].confidence, "unknown")
        self.assertIsNone(links[0].observed_at)
        self.assertNotEqual(links[0].confidence, "observed")

        link = physical_link_from_neighbor(
            source_asset_id="a",
            target_asset_id="b",
            protocol="lldp",
            confidence="observed",
            observed_at=1.0,
            now=now,
        )
        self.assertEqual(link.confidence, "unknown")

    def test_ih03_discover_enrolled_does_not_invent_healthy(self):
        platform = DigitalTwinPlatform(discovery=_EnrolledDiscovery())
        platform.discover(now=time.time())
        state = platform.registry.get_by_adapter("enrolled_dev") or platform.registry.get_by_name(
            "enrolled-dev"
        )
        self.assertIsNotNone(state)
        assert state is not None
        self.assertNotEqual(state.health, "healthy")
        self.assertEqual(state.health, "unknown")

    def test_ih04_healthy_refused_unless_observed_confidence(self):
        reg = UnifiedAssetRegistry()
        created = reg.ensure_from_catalog(
            kind="compute",
            name="host-a",
            adapter_id="host_a",
            health="healthy",
            confidence="unknown",
            observed_at=time.time(),
        )
        self.assertNotEqual(created.health, "healthy")
        self.assertFalse(created.health == "healthy" and created.confidence == "unknown")

        now = 1_000_000.0
        skewed = reg.ensure_from_catalog(
            kind="compute",
            name="host-b",
            adapter_id="host_b",
            health="healthy",
            confidence="observed",
            observed_at=now + 10_000.0,
            now=now,
        )
        self.assertEqual(skewed.confidence, "unknown")
        self.assertNotEqual(skewed.health, "healthy")

        observed = reg.ensure_from_catalog(
            kind="compute",
            name="host-c",
            adapter_id="host_c",
            health="healthy",
            confidence="observed",
            observed_at=now,
            now=now,
        )
        self.assertEqual(observed.confidence, "observed")
        self.assertEqual(observed.health, "healthy")

    def test_h4_enrolled_edges_are_not_observed(self):
        platform = DigitalTwinPlatform(
            enrolled_dependencies={"technitium_dns": ["mikrotik_crs328"]}
        )
        graph = build_live_dependency_graph(
            platform.registry, enrolled_dependencies=platform.enrolled_dependencies
        )
        self.assertTrue(graph.edge_meta)
        for conf in graph.edge_meta.values():
            self.assertNotEqual(conf, "observed")
            self.assertEqual(conf, "inferred")

    def test_h5_discovery_bridge_missing_confidence_is_unknown(self):
        bridge = DiscoveryBridge(
            inventory_fn=lambda: [{"id": "inv-a", "hostname": "inv-a", "status": "enrolled"}]
        )
        rows = bridge.discover(now=1.0)
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0].get("confidence_class"), "unknown")

        from pathlib import Path

        src = Path(__file__).resolve().parents[1].joinpath(
            "resolver/infrastructure/twin/discovery_bridge.py"
        ).read_text()
        self.assertNotIn('setdefault("confidence_class", "observed")', src)
        self.assertIn('payload["confidence_class"] = "unknown"', src)

    def test_h6_topology_nodes_not_hardcoded_observed(self):
        now = time.time()
        platform = DigitalTwinPlatform(
            topology=_EdgeTopology([], nodes=["crs328-core", "ccr2004-edge"])
        )
        platform.ingest_topology(now=now)
        for name in ("crs328-core", "ccr2004-edge"):
            state = platform.registry.get_by_name(name)
            self.assertIsNotNone(state)
            assert state is not None
            self.assertNotEqual(state.confidence, "observed")
            self.assertEqual(state.confidence, "unknown")
            self.assertEqual(state.health, "unknown")
            self.assertIsNone(state.last_observed_at)

    def test_h6_mapping_observed_requires_fresh_last_seen(self):
        now = 1_000_000.0
        platform = DigitalTwinPlatform(
            topology=_EdgeTopology(
                [],
                nodes=[
                    {"id": "node-fresh", "confidence": "observed", "last_seen": now - 10},
                    {"id": "node-stale", "confidence": "observed", "last_seen": 1.0},
                    {"id": "node-missing", "confidence": "observed"},
                ],
            )
        )
        platform.ingest_topology(now=now)
        fresh = platform.registry.get_by_name("node-fresh")
        stale = platform.registry.get_by_name("node-stale")
        missing = platform.registry.get_by_name("node-missing")
        assert fresh and stale and missing
        # Mapping port is not an independent observer; last_seen is not observation.
        for state in (fresh, stale, missing):
            self.assertEqual(state.confidence, "unknown")
            self.assertIsNone(state.last_observed_at)
            self.assertEqual(state.health, "unknown")

    def test_mapping_port_fresh_last_seen_is_not_observed(self):
        now = 1_000_000.0
        platform = DigitalTwinPlatform(
            topology=_EdgeTopology(
                [],
                nodes=[{"id": "node-fresh", "confidence": "observed", "last_seen": now - 10}],
            )
        )
        platform.ingest_topology(now=now)
        state = platform.registry.get_by_name("node-fresh")
        assert state is not None
        self.assertNotEqual(state.confidence, "observed")
        self.assertEqual(state.confidence, "unknown")
        self.assertIsNone(state.last_observed_at)

    def test_edge_missing_last_seen_does_not_use_ingest_stamp(self):
        stamp = 1_000_000.0
        platform = DigitalTwinPlatform(
            topology=_EdgeTopology(
                [
                    {
                        "kind": "neighbor",
                        "source": "crs328-core",
                        "target": "ccr2004-edge",
                        "confidence": "reciprocal",
                        "protocols": ["lldp"],
                    }
                ]
            )
        )
        platform.ingest_topology(now=stamp)
        links = platform.registry.links()
        self.assertTrue(links)
        self.assertEqual(links[0].confidence, "unknown")
        self.assertIsNone(links[0].observed_at)
        graph = platform.api_graph(now=stamp)
        edge = (graph.get("edges") or [None])[0]
        self.assertIsNotNone(edge)
        self.assertEqual(edge["confidence"], "unknown")
        self.assertIsNone(edge["observed_at"])

    def test_discover_missing_observed_not_ingest_now(self):
        class _Disc:
            def discover(self, *, now: float | None = None):
                return [{"id": "x", "hostname": "x", "status": "enrolled"}]

        stamp = 12345.0
        platform = DigitalTwinPlatform(discovery=_Disc())
        platform.discover(now=stamp)
        state = platform.registry.get_by_name("x")
        assert state is not None
        self.assertIsNone(state.last_observed_at)
        self.assertEqual(state.confidence, "unknown")
        self.assertEqual(state.health, "unknown")

    def test_probe_missing_observed_not_ingest_now(self):
        class _Pr:
            def probe_all(self, *, now: float | None = None):
                return [{"adapter_id": "technitium_dns", "status": "ok", "collector": "fake"}]

            def probe(self, adapter_id: str, *, now: float | None = None):
                return self.probe_all(now=now)[0]

        stamp = 99999.0
        platform = DigitalTwinPlatform(probes=_Pr())
        platform.collect_health(now=stamp)
        state = platform.registry.get_by_adapter("technitium_dns")
        assert state is not None
        self.assertNotEqual(state.last_observed_at, stamp)
        self.assertNotEqual(state.confidence, "observed")
        self.assertNotEqual(state.health, "healthy")

    def test_scenario_result_labeled_synthetic(self):
        platform = DigitalTwinPlatform(
            enrolled_dependencies={"starlink": ["mikrotik_ccr2004"]}
        )
        out = platform.run_scenarios(kind="loss_of_path")
        self.assertEqual(out.get("evidence_class"), "synthetic")
        self.assertFalse(out.get("physical_writes"))
        envelope = platform.run_scenarios()
        self.assertEqual(envelope.get("evidence_class"), "synthetic")
        self.assertFalse(envelope.get("physical_writes"))
        for row in envelope.get("scenarios") or []:
            self.assertEqual(row.get("evidence_class"), "synthetic")

    def test_original_ih01_ih02_ih03_ih04_dth1(self):
        now = time.time()
        platform = DigitalTwinPlatform(
            topology=_EdgeTopology(
                [
                    {
                        "kind": "neighbor",
                        "source": "crs328-core",
                        "target": "ccr2004-edge",
                        "protocols": ["lldp"],
                        "last_seen": now,
                    }
                ]
            )
        )
        platform.ingest_topology(now=now)
        self.assertEqual(platform.registry.links()[0].confidence, "unknown")

        platform = DigitalTwinPlatform(
            topology=_EdgeTopology(
                [
                    {
                        "kind": "neighbor",
                        "source": "crs328-core",
                        "target": "ccr2004-edge",
                        "confidence": "reciprocal",
                        "protocols": ["lldp"],
                        "last_seen": 1.0,
                    }
                ]
            )
        )
        platform.ingest_topology(now=1e9)
        self.assertNotEqual(platform.registry.links()[0].confidence, "observed")

        class _Disc:
            def discover(self, *, now: float | None = None):
                return [
                    {
                        "id": "enrolled_dev",
                        "hostname": "enrolled-dev",
                        "status": "enrolled",
                        "confidence_class": "observed",
                    }
                ]

        platform = DigitalTwinPlatform(discovery=_Disc())
        platform.discover(now=now)
        state = platform.registry.get_by_name("enrolled-dev")
        assert state is not None
        self.assertNotEqual(state.health, "healthy")

        created = UnifiedAssetRegistry().ensure_from_catalog(
            kind="c", name="h", adapter_id="h", health="healthy", confidence="unknown"
        )
        self.assertNotEqual(created.health, "healthy")

        result = TwinPredictiveAdapter(twin=DigitalTwinPlatform()).topology_cascade_forecast(
            "starlink", scope="connectivity"
        )
        self.assertEqual(result.status, "unavailable")

    def test_fleet_probe_does_not_invent_observed_stamp(self):
        from pathlib import Path

        from resolver.infrastructure.twin.adapter_probes import FleetAdapterProbe

        src = Path(__file__).resolve().parents[1].joinpath(
            "resolver/infrastructure/twin/adapter_probes.py"
        ).read_text()
        self.assertNotIn('setdefault("observed"', src)
        self.assertNotIn("setdefault('observed'", src)

        probe = FleetAdapterProbe(
            collector=lambda adapter_id, ctx: {
                "adapter_id": adapter_id,
                "status": "ok",
                "authority": "none",
                "automatic_write": False,
            }
        )
        row = probe.probe("technitium_dns", now=12345.0)
        self.assertNotIn("observed", row)
        self.assertNotEqual(row.get("observed"), 12345.0)

        kept = FleetAdapterProbe(
            collector=lambda adapter_id, ctx: {
                "adapter_id": adapter_id,
                "status": "ok",
                "observed": 99.0,
            }
        ).probe("technitium_dns", now=12345.0)
        self.assertEqual(kept.get("observed"), 99.0)

        def _boom(adapter_id, ctx=None):
            raise RuntimeError("collector failed")

        failed = FleetAdapterProbe(collector=_boom).probe("technitium_dns", now=12345.0)
        self.assertNotIn("observed", failed)
        self.assertEqual(failed.get("status"), "Unknown")

        platform = DigitalTwinPlatform(probes=probe)
        platform.collect_health(now=12345.0)
        state = platform.registry.get_by_adapter("technitium_dns")
        assert state is not None
        self.assertIsNone(state.last_observed_at)
        self.assertNotEqual(state.confidence, "observed")
        self.assertNotEqual(state.health, "healthy")

    def test_mapping_caller_last_seen_is_not_observation(self):
        now = 1_000_000.0
        platform = DigitalTwinPlatform(
            topology=_EdgeTopology(
                [],
                nodes=[
                    {"id": "node-fresh", "confidence": "observed", "last_seen": now - 10},
                    {"id": "node-obs-at", "confidence": "inferred", "observed_at": now - 5},
                    {"id": "node-obs", "confidence": "inferred", "observed": now - 3},
                ],
            )
        )
        platform.ingest_topology(now=now)
        for name in ("node-fresh", "node-obs-at", "node-obs"):
            state = platform.registry.get_by_name(name)
            assert state is not None
            self.assertEqual(state.confidence, "unknown")
            self.assertIsNone(state.last_observed_at)
            self.assertEqual(state.health, "unknown")

    def test_dt_map_edge_reciprocal_fresh_last_seen_is_not_observed(self):
        now = 1_000_000.0
        platform = DigitalTwinPlatform(
            topology=_EdgeTopology(
                [
                    {
                        "kind": "neighbor",
                        "source": "crs328-core",
                        "target": "ccr2004-edge",
                        "confidence": "reciprocal",
                        "protocols": ["lldp"],
                        "last_seen": now - 10,
                    }
                ]
            )
        )
        platform.ingest_topology(now=now)
        links = platform.registry.links()
        self.assertTrue(links)
        self.assertNotEqual(links[0].confidence, "observed")
        self.assertEqual(links[0].confidence, "unknown")
        self.assertIsNone(links[0].observed_at)
        self.assertNotEqual(links[0].observed_at, now - 10)

    def test_dt_change_stamp_missing_observed_at_stays_missing(self):
        import tempfile
        from pathlib import Path

        from resolver.domain.contracts.events import infrastructure_event
        from resolver.domain.contracts.twin import new_topology_change
        from resolver.infrastructure.persistence.event_store import SqliteEventStore
        from resolver.infrastructure.twin.event_projection import EventStoreTwinSource

        stamp = 1_000_000.0
        platform = DigitalTwinPlatform(
            topology=_EdgeTopology(
                [
                    {
                        "kind": "neighbor",
                        "source": "crs328-core",
                        "target": "ccr2004-edge",
                        "confidence": "reciprocal",
                        "protocols": ["lldp"],
                    }
                ]
            )
        )
        platform.ingest_topology(now=stamp)
        links = platform.registry.links()
        self.assertTrue(links)
        self.assertIsNone(links[0].observed_at)
        changes = platform.topology_changes(limit=20)
        rows = [c for c in (changes.get("changes") or []) if c.get("change_type") == "link_upsert"]
        self.assertTrue(rows)
        for row in rows:
            self.assertIsNone(row.get("observed_at"))
            self.assertNotAlmostEqual(float(row.get("observed_at") or 0.0), stamp)

        change = new_topology_change(
            change_type="link_upsert",
            asset_id="asset-a",
            confidence="unknown",
            observed_at=None,
        )
        self.assertIsNone(change.observed_at)

        built = infrastructure_event(
            type="twin.topology_change",
            source="digital_twin",
            subject="crs328-core",
            observed_at=None,
            evidence_class="unknown",
        )
        self.assertIsNone(built.get("observed_at"))

        with tempfile.TemporaryDirectory() as tmp:
            store = SqliteEventStore(Path(tmp) / "twin-stamp.db")
            source = EventStoreTwinSource(store)
            published = source.publish_topology_changes(
                [
                    {
                        "id": change.id,
                        "change_type": "link_upsert",
                        "asset_id": "crs328-core",
                        "confidence": "unknown",
                        "observed_at": None,
                    }
                ]
            )
            self.assertEqual(published, 1)
            events = list(source.iter_since(0, batch_size=10))
            self.assertEqual(len(events), 1)
            self.assertIsNone(events[0].get("observed_at"))
            payload = events[0].get("payload") or {}
            self.assertIsNone(payload.get("source_observed_at"))

            rebuild = DigitalTwinPlatform(events=source)
            rebuild.rebuild_from_events(now=stamp)
            state = rebuild.registry.get_by_name("crs328-core")
            assert state is not None
            self.assertIsNone(state.last_observed_at)
            self.assertEqual(state.confidence, "unknown")
            self.assertNotEqual(state.last_observed_at, stamp)

    def test_dt_fidelity_unknown_confidence_is_not_perfect(self):
        from resolver.domain.twin.fidelity import divergence_score

        now = time.time()
        platform = DigitalTwinPlatform()
        created = platform.registry.ensure_from_catalog(
            kind="dns",
            name="dns-a",
            adapter_id="technitium_dns",
            health="healthy",
            confidence="observed",
            observed_at=now,
            now=now,
        )
        missing = divergence_score(
            [created],
            {"technitium_dns": {"status": "healthy"}},
        )
        unknown = divergence_score(
            [created],
            {"technitium_dns": {"status": "healthy", "confidence": "unknown"}},
        )
        self.assertNotEqual(missing["fidelity_score"], 1.0)
        self.assertNotEqual(unknown["fidelity_score"], 1.0)
        self.assertGreaterEqual(int(missing["diverged"]), 1)
        self.assertGreaterEqual(int(unknown["diverged"]), 1)

    def test_disc_caller_obs_not_trusted(self):
        now = 1_000_000_000.0

        class _Disc:
            def discover(self, *, now: float | None = None):
                return [
                    {
                        "id": "disc-a",
                        "hostname": "disc-a",
                        "adapter_id": "disc-a",
                        "confidence_class": "observed",
                        "observed": now - 10,
                        "status": "observed",
                    }
                ]

        platform = DigitalTwinPlatform(discovery=_Disc())
        platform.discover(now=now)
        state = platform.registry.get_by_name("disc-a")
        assert state is not None
        self.assertEqual(state.confidence, "unknown")
        self.assertIsNone(state.last_observed_at)
        self.assertEqual(state.health, "unknown")

        bridge = DiscoveryBridge(
            inventory_fn=lambda: [
                {
                    "id": "inv-b",
                    "hostname": "inv-b",
                    "confidence_class": "observed",
                    "observed": now - 10,
                }
            ]
        )
        rows = bridge.discover(now=now)
        self.assertEqual(rows[0].get("confidence_class"), "unknown")
        self.assertNotIn("observed", rows[0])

    def test_health_with_ts_does_not_promote_observed_healthy(self):
        now = 1_000_000_000.0

        class _Pr:
            def probe_all(self, *, now: float | None = None):
                return [
                    {
                        "adapter_id": "technitium_dns",
                        "status": "ok",
                        "observed": now - 10,
                        "collector": "fake",
                    }
                ]

            def probe(self, adapter_id: str, *, now: float | None = None):
                return self.probe_all(now=now)[0]

        platform = DigitalTwinPlatform(probes=_Pr())
        platform.collect_health(now=now)
        state = platform.registry.get_by_adapter("technitium_dns")
        assert state is not None
        self.assertNotEqual(state.confidence, "observed")
        self.assertEqual(state.confidence, "unknown")
        self.assertNotEqual(state.health, "healthy")
        self.assertIsNone(state.last_observed_at)

    def test_event_caller_obs_not_trusted(self):
        now = 1_000_000_000.0

        class _Ev:
            def high_water(self) -> int:
                return 1

            def iter_since(self, sequence: int = 0, *, batch_size: int = 500):
                yield {
                    "sequence": 1,
                    "type": "device.health",
                    "source": "caller",
                    "subject": "starlink",
                    "observed_at": now - 10,
                    "evidence_class": "observed",
                    "payload": {"status": "ok"},
                }

        platform = DigitalTwinPlatform(events=_Ev())
        platform.rebuild_from_events(now=now)
        state = platform.registry.get_by_name("starlink") or platform.registry.get_by_adapter(
            "starlink"
        )
        assert state is not None
        self.assertNotEqual(state.confidence, "observed")
        self.assertEqual(state.confidence, "unknown")
        self.assertNotEqual(state.health, "healthy")
        self.assertIsNone(state.last_observed_at)

    def test_blast_enrolled_unknown_twin_not_observed(self):
        platform = DigitalTwinPlatform()
        state = platform.registry.get_by_adapter("starlink")
        assert state is not None
        self.assertEqual(state.confidence, "unknown")
        blast = platform.blast_radius("starlink")
        self.assertNotEqual(blast.get("confidence"), "observed")
        self.assertEqual(blast.get("confidence"), "unknown")

    def test_ih04b_upsert_refuses_healthy_unknown(self):
        reg = UnifiedAssetRegistry()
        created = reg.ensure_from_catalog(
            kind="compute",
            name="host-d",
            adapter_id="host_d",
            health="unknown",
            confidence="unknown",
        )
        bad = TwinAssetState(
            asset=created.asset,
            adapter_id=created.adapter_id,
            health="healthy",
            confidence="unknown",
            last_observed_at=time.time(),
        )
        with self.assertRaises(ValueError) as ctx:
            reg.upsert_asset(bad)
        self.assertIn("healthy_requires_observed_confidence", str(ctx.exception))
        kept = reg.get(created.asset.id)
        assert kept is not None
        self.assertNotEqual(kept.health, "healthy")


if __name__ == "__main__":
    unittest.main()

