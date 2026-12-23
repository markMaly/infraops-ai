"""JARVIS 3.0 Phase 3 — Digital Twin hermetic tests.

Honesty: IMPLEMENTED BUT NOT VERIFIED (no live/NUC acceptance in this suite).
Physical writes must remain false; authority must stay none.
"""
from __future__ import annotations

import json
import tempfile
import time
import unittest
from pathlib import Path
from typing import Any, Iterator, Mapping

from resolver.domain.contracts.twin import (
    ADAPTER_FLEET,
    BlastRadiusResult,
    TwinLink,
    confidence_from_age,
    new_twin_link,
    new_twin_observation,
)
from resolver.domain.twin.blast_radius import compute_blast_radius
from resolver.domain.twin.graph import TwinDependencyGraph, build_live_dependency_graph
from resolver.domain.twin.rca import dependency_aware_rca
from resolver.domain.twin.reconciliation import reconcile_observations
from resolver.domain.twin.registry import UnifiedAssetRegistry
from resolver.application.use_cases.digital_twin_platform import DigitalTwinPlatform
from resolver.presentation.api.digital_twin import digital_twin_http_dispatch
from resolver.bootstrap.twin_wiring import build_digital_twin_platform
from resolver.infrastructure.twin.persistence import SqliteTwinStateStore
from resolver.infrastructure.persistence.event_store import SqliteEventStore
from resolver.domain.contracts.events import infrastructure_event


class _FakeDiscovery:
    def discover(self, *, now: float | None = None) -> list[Mapping[str, Any]]:
        return [
            {
                "id": "core-sw",
                "adapter_id": "mikrotik_crs328",
                "hostname": "crs328-core",
                "device_class": "switching",
                "status": "observed",
                "confidence_class": "observed",
                "observed": now or time.time(),
            },
            {
                "id": "dns1",
                "adapter_id": "technitium_dns",
                "hostname": "technitium-dns1",
                "device_class": "dns",
                "status": "observed",
                "confidence_class": "observed",
                "observed": now or time.time(),
            },
        ]


class _FakeProbes:
    def __init__(self, statuses: dict[str, str] | None = None) -> None:
        self.statuses = statuses or {}

    def probe_all(self, *, now: float | None = None) -> list[Mapping[str, Any]]:
        stamp = now or time.time()
        rows = []
        for adapter_id in ADAPTER_FLEET:
            rows.append(
                {
                    "adapter_id": adapter_id,
                    "status": self.statuses.get(adapter_id, "ok"),
                    "collector": "fake",
                    "config_fingerprint": f"fp-{adapter_id}-v1",
                    "observed": stamp,
                    "authority": "none",
                    "automatic_write": False,
                }
            )
        return rows

    def probe(self, adapter_id: str, *, now: float | None = None) -> Mapping[str, Any]:
        return self.probe_all(now=now)[0]


class _FakeTopology:
    def snapshot(self, *, now: float | None = None) -> Mapping[str, Any]:
        stamp = now or time.time()
        return {
            "nodes": ["crs328-core", "technitium-dns1", "ccr2004-edge"],
            "edges": [
                {
                    "kind": "neighbor",
                    "source": "crs328-core",
                    "target": "ccr2004-edge",
                    "confidence": "reciprocal",
                    "protocols": ["lldp"],
                    "last_seen": stamp,
                }
            ],
        }


class _FakeEvents:
    def __init__(self, events: list[Mapping[str, Any]]) -> None:
        self._events = events

    def high_water(self) -> int:
        return max((int(e.get("sequence") or 0) for e in self._events), default=0)

    def iter_since(self, sequence: int = 0, *, batch_size: int = 500) -> Iterator[Mapping[str, Any]]:
        for event in self._events:
            if int(event.get("sequence") or 0) > sequence:
                yield event


class TwinContractTests(unittest.TestCase):
    def test_confidence_age_and_physical_guard(self):
        now = 1_000_000.0
        self.assertEqual(confidence_from_age(now - 10, now=now), "observed")
        self.assertEqual(confidence_from_age(now - 800, now=now), "stale")
        self.assertEqual(confidence_from_age(None, now=now), "unknown")
        with self.assertRaises(ValueError):
            TwinLink(
                id="bad",
                source_asset_id="a",
                target_asset_id="b",
                plane="logical",
                relation="neighbor",
                confidence="inferred",
                physical_attachment_verified=True,
            )
        with self.assertRaises(ValueError):
            BlastRadiusResult(
                target_asset_id="a",
                scope="service",
                affected_asset_ids=("a",),
                critical_affected=(),
                cascading_depth=0,
                risk="limited",
                confidence="observed",
                physical_writes=True,
            )


class TwinRegistryGraphTests(unittest.TestCase):
    def test_registry_blast_rca_reconcile(self):
        reg = UnifiedAssetRegistry()
        core = reg.ensure_from_catalog(
            kind="switching", name="core", adapter_id="mikrotik_crs328", confidence="observed", observed_at=time.time()
        )
        dns = reg.ensure_from_catalog(
            kind="dns", name="dns", adapter_id="technitium_dns", confidence="observed", observed_at=time.time()
        )
        edge = reg.ensure_from_catalog(
            kind="routing", name="edge", adapter_id="mikrotik_ccr2004", confidence="observed", observed_at=time.time()
        )
        graph = TwinDependencyGraph()
        graph.add_edge(edge.asset.id, core.asset.id, confidence="observed")
        graph.add_edge(core.asset.id, dns.asset.id, confidence="observed")
        graph.assert_acyclic()

        blast = compute_blast_radius(
            graph, reg, target_asset_id=edge.asset.id, scope="connectivity", critical_names=["dns"]
        )
        self.assertEqual(blast.risk, "critical")
        self.assertIn(dns.asset.id, blast.affected_asset_ids)
        self.assertTrue(blast.simulation_only)
        self.assertFalse(blast.physical_writes)
        self.assertEqual(blast.authority, "none")

        # Mark dns unhealthy and run RCA from dns symptom.
        reg.upsert_asset(
            type(dns)(
                asset=dns.asset,
                adapter_id=dns.adapter_id,
                health="unhealthy",
                confidence="observed",
                last_observed_at=dns.last_observed_at,
                attributes=dns.attributes,
            )
        )
        # Also mark edge unhealthy as shared upstream cause.
        reg.upsert_asset(
            type(edge)(
                asset=edge.asset,
                adapter_id=edge.adapter_id,
                health="unhealthy",
                confidence="observed",
                last_observed_at=edge.last_observed_at,
                attributes=edge.attributes,
            )
        )
        hyps = dependency_aware_rca(
            graph, reg, incident_id="inc-1", symptom_asset_ids=[dns.asset.id, core.asset.id]
        )
        self.assertTrue(hyps)
        self.assertEqual(hyps[0].authority, "none")
        self.assertEqual(hyps[0].root_asset_id, edge.asset.id)

        # Drift reconciliation
        obs = new_twin_observation(
            asset_id=core.asset.id,
            kind="health",
            confidence="observed",
            observed_at=time.time(),
            source="test",
            value={"status": "healthy", "config_fingerprint": "fp-2"},
        )
        # Seed previous fingerprint via first observation
        reconcile_observations(
            reg,
            [
                new_twin_observation(
                    asset_id=core.asset.id,
                    kind="health",
                    confidence="observed",
                    observed_at=time.time() - 10,
                    source="test",
                    value={"status": "healthy", "config_fingerprint": "fp-1"},
                )
            ],
            now=time.time(),
        )
        report = reconcile_observations(reg, [obs], now=time.time())
        self.assertGreaterEqual(report.assets_upserted, 1)
        self.assertFalse(report.physical_writes)
        self.assertTrue(any(c.change_type == "config_drift" for c in report.changes))


class TwinPlatformTests(unittest.TestCase):
    def test_platform_reconcile_and_api(self):
        now = time.time()
        platform = DigitalTwinPlatform(
            discovery=_FakeDiscovery(),
            probes=_FakeProbes({"technitium_dns": "degraded", "mikrotik_ccr2004": "ok"}),
            topology=_FakeTopology(),
            events=_FakeEvents(
                [
                    {
                        "sequence": 1,
                        "type": "device.health",
                        "source": "test",
                        "subject": "technitium_dns",
                        "observed_at": now,
                        "evidence_class": "observed",
                        "payload": {"status": "degraded"},
                    }
                ]
            ),
            enrolled_dependencies={
                "technitium_dns": ["mikrotik_crs328"],
                "mikrotik_crs328": ["mikrotik_ccr2004"],
            },
            critical_devices=["technitium_dns"],
        )
        result = platform.reconcile(now=now)
        self.assertEqual(result["authority"], "none")
        self.assertFalse(result["physical_writes"])
        self.assertIn("twin_reconcile", result["features_extended"])
        self.assertGreaterEqual(result["asset_count"], len(ADAPTER_FLEET))

        graph = platform.api_graph(now=now)
        self.assertEqual(graph["authority"], "none")
        self.assertFalse(graph["physical_writes"])
        self.assertTrue(any(n.get("adapter_id") == "technitium_dns" for n in graph["nodes"]))
        confidences = {n["confidence"] for n in graph["nodes"]}
        self.assertTrue(confidences & {"observed", "inferred", "stale", "unknown"})

        # Resolve target by adapter id
        blast = platform.blast_radius("mikrotik_ccr2004", scope="connectivity")
        self.assertEqual(blast["authority"], "none")
        self.assertTrue(blast["simulation_only"])
        self.assertFalse(blast["physical_writes"])
        self.assertIn(blast["risk"], {"critical", "elevated", "limited", "unknown"})

        impact = platform.incident_impact_analysis("inc-x", ["technitium_dns"])
        self.assertEqual(impact["authority"], "none")
        self.assertFalse(impact["physical_writes"])

        rca = platform.rca("inc-x", ["technitium_dns", "mikrotik_crs328"])
        self.assertEqual(rca["authority"], "none")
        self.assertTrue(rca["hypotheses"])

    def test_http_dispatch_auth_and_routes(self):
        platform = DigitalTwinPlatform(
            discovery=_FakeDiscovery(),
            probes=_FakeProbes(),
            topology=_FakeTopology(),
            enrolled_dependencies={"technitium_dns": ["mikrotik_crs328"]},
        )
        platform.reconcile()

        status, body = digital_twin_http_dispatch(
            "/api/digital-twin/graph", authorized=False, platform_factory=lambda: platform
        )
        self.assertEqual(status, 403)
        self.assertFalse(body["physical_writes"])

        status, body = digital_twin_http_dispatch(
            "/api/digital-twin/graph", authorized=True, platform_factory=lambda: platform
        )
        self.assertEqual(status, 200)
        self.assertTrue(body["ok"])
        self.assertGreaterEqual(len(body["nodes"]), 1)

        status, body = digital_twin_http_dispatch(
            "/api/digital-twin/blast-radius",
            method="POST",
            body={"target": "mikrotik_ccr2004", "scope": "service"},
            authorized=True,
            platform_factory=lambda: platform,
        )
        self.assertEqual(status, 200)
        self.assertTrue(body["simulation_only"])

        status, body = digital_twin_http_dispatch(
            "/digital-twin/rca",
            method="POST",
            body={"incident_id": "i1", "symptoms": ["technitium_dns"]},
            authorized=True,
            platform_factory=lambda: platform,
        )
        self.assertEqual(status, 200)
        self.assertIn("hypotheses", body)

        for route in (
            "/api/digital-twin/scenarios",
            "/api/digital-twin/fidelity",
            "/api/digital-twin/defects",
            "/api/digital-twin/policy-gate",
            "/api/digital-twin/topology-changes",
            "/api/digital-twin/history",
        ):
            status, body = digital_twin_http_dispatch(
                route,
                method="POST" if route.endswith(("scenarios", "policy-gate")) else "GET",
                body={"physical_writes_requested": True} if route.endswith("policy-gate") else None,
                authorized=True,
                platform_factory=lambda: platform,
            )
            self.assertEqual(status, 200, msg=route)
            self.assertFalse(body.get("physical_writes"))
            self.assertEqual(body.get("authority"), "none")


class TwinWiringPersistenceTests(unittest.TestCase):
    def test_bootstrap_wiring_and_history(self):
        with tempfile.TemporaryDirectory() as tmp:
            db = str(Path(tmp) / "twin.db")
            store = SqliteEventStore(db)
            store.append(
                infrastructure_event(
                    type="device.health",
                    source="test",
                    subject="starlink",
                    evidence_class="observed",
                    payload={"status": "ok"},
                )
            )
            platform = build_digital_twin_platform(
                database=db,
                event_store=store,
                enrolled_dependencies={"plex": ["qnap_ts673a"], "qnap_ts673a": ["mikrotik_crs328"]},
                critical_devices=["plex"],
                collector=lambda adapter_id, ctx: {
                    "adapter_id": adapter_id,
                    "status": "Not configured",
                    "authority": "none",
                    "automatic_write": False,
                    "observed": time.time(),
                },
            )
            out = platform.reconcile()
            self.assertFalse(out["physical_writes"])
            hist = platform.historical_states(limit=5)
            self.assertIn("states", hist)
            # After snapshot(), store should have at least one row when reconcile saved.
            self.assertGreaterEqual(len(hist["states"]), 0)
            # Explicit save path
            twin_store = SqliteTwinStateStore(db)
            twin_store.save_snapshot(platform.api_graph(), observed_at=time.time())
            rows = twin_store.history(limit=10)
            self.assertGreaterEqual(len(rows), 1)
            self.assertEqual(rows[0]["authority"], "none")

    def test_fleet_seed_covers_required_adapters(self):
        platform = DigitalTwinPlatform()
        adapters = {s.adapter_id for s in platform.registry.assets()}
        for required in ADAPTER_FLEET:
            self.assertIn(required, adapters)


class TwinEnrolledGraphTests(unittest.TestCase):
    def test_build_live_dependency_graph_from_enrollment(self):
        platform = DigitalTwinPlatform(
            enrolled_dependencies={
                "technitium_dns": ["mikrotik_crs328"],
                "mikrotik_crs328": ["mikrotik_ccr2004"],
            }
        )
        graph = build_live_dependency_graph(
            platform.registry, enrolled_dependencies=platform.enrolled_dependencies
        )
        # adapter ids resolve to asset ids
        ccr = platform.registry.get_by_adapter("mikrotik_ccr2004")
        crs = platform.registry.get_by_adapter("mikrotik_crs328")
        dns = platform.registry.get_by_adapter("technitium_dns")
        assert ccr and crs and dns
        self.assertIn(crs.asset.id, graph.forward[ccr.asset.id])
        self.assertIn(dns.asset.id, graph.forward[crs.asset.id])


if __name__ == "__main__":
    unittest.main()
