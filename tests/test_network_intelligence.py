"""Network intelligence hermetic tests (fail-closed)."""
from __future__ import annotations

import os
import tempfile
import unittest
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Sequence
from unittest.mock import patch

from resolver.application.use_cases.network_intelligence import (
    NetworkIntelligenceService,
    network_feature_honesty,
)
from resolver.bootstrap.network_wiring import network_wiring_status, wire_network_intelligence
from resolver.domain.contracts.network_intelligence import (
    INTEGRATION_SURFACES,
    NETWORK_SCHEMA_VERSION,
    DriftPropertyAdvisory,
    HiddenProblemSurface,
    NetworkNode,
    TopologyComposeResult,
    WanPolicyAdvisory,
    WanPathLossResult,
    dependency_blocked_statuses,
)
from resolver.infrastructure.adapters.network_integration import (
    EvidenceMemoryNetworkAdapter,
    EvidenceTwinNetworkAdapter,
    UnavailableMemoryNetworkAdapter,
    UnavailableTwinNetworkAdapter,
    memory_store_contract_satisfied,
    twin_adapter_for,
    twin_graph_contract_satisfied,
)
from resolver.infrastructure.persistence.event_store import SqliteEventStore


@dataclass
class _CountingMutateProbe:
    calls: list[Mapping[str, Any]] = field(default_factory=list)

    def mutate_v10(self, **kwargs: Any) -> Mapping[str, Any]:
        self.calls.append(dict(kwargs))
        raise RuntimeError("multiwan_v10_mutate_forbidden")


@dataclass
class HermeticNetworkCollector:
    """Test-only collector — attests identities; never mutates."""

    attested: dict[str, dict[str, Any]] = field(default_factory=dict)

    def collect(self, *, target: str) -> Mapping[str, Any]:
        row = self.attested.get(str(target))
        if not row:
            return {
                "identity": str(target),
                "status": "unavailable",
                "evidence": False,
                "attested": False,
            }
        out = dict(row)
        out.setdefault("identity", str(target))
        return out

    def list_observed(self) -> tuple[Mapping[str, Any], ...]:
        rows = []
        for ident, row in self.attested.items():
            item = dict(row)
            item.setdefault("identity", ident)
            rows.append(item)
        return tuple(rows)


def _collector_for(*identities: str, enrolled: bool = True) -> HermeticNetworkCollector:
    return HermeticNetworkCollector(
        attested={
            ident: {
                "status": "observed",
                "evidence": True,
                "attested": True,
                "enrolled": enrolled,
            }
            for ident in identities
        }
    )


@dataclass
class _CountingRestoreProbe:
    calls: list[Mapping[str, Any]] = field(default_factory=list)

    def restore_full_config(self, **kwargs: Any) -> Mapping[str, Any]:
        self.calls.append(dict(kwargs))
        raise RuntimeError("full_config_restore_forbidden")


@dataclass
class HermeticTwinGraph:
    """Test-only TwinDependencyGraph shape: nodes + forward + descendants/ancestors.

    Does not implement resolve_asset / has_node / node_ids — matches #31.
    """

    nodes: set[str] = field(default_factory=set)
    forward: dict[str, set[str]] = field(default_factory=dict)
    reverse: dict[str, set[str]] = field(default_factory=dict)

    def add_node(self, asset_id: str) -> None:
        self.nodes.add(str(asset_id))

    def add_edge(self, parent: str, child: str) -> None:
        p, c = str(parent), str(child)
        if p not in self.nodes or c not in self.nodes:
            raise ValueError("edge_endpoints_missing")
        if p == c:
            raise ValueError("dependency_self_loop")
        self.forward.setdefault(p, set()).add(c)
        self.reverse.setdefault(c, set()).add(p)

    def descendants(self, root: str) -> set[str]:
        affected: set[str] = set()
        todo = [root]
        while todo:
            node = todo.pop()
            if node in affected:
                continue
            affected.add(node)
            todo.extend(self.forward.get(node, ()))
        return affected

    def ancestors(self, leaf: str) -> set[str]:
        seen: set[str] = set()
        todo = [leaf]
        while todo:
            node = todo.pop()
            if node in seen:
                continue
            seen.add(node)
            todo.extend(self.reverse.get(node, ()))
        return seen

    def cascading_depth(self, root: str) -> int:
        # Intentionally unbounded like #31 — Network wrapper must not call this on cycles.
        depth = {root: 0}
        todo = [root]
        max_d = 0
        while todo:
            node = todo.pop()
            for child in self.forward.get(node, ()):
                nd = depth[node] + 1
                if child not in depth or nd > depth[child]:
                    depth[child] = nd
                    max_d = max(max_d, nd)
                    todo.append(child)
        return max_d


@dataclass
class HermeticTwinRegistry:
    by_name: dict[str, str] = field(default_factory=dict)
    by_adapter: dict[str, str] = field(default_factory=dict)

    def get(self, asset_id: str) -> Any:
        if asset_id in set(self.by_name.values()) | set(self.by_adapter.values()):
            return {"id": asset_id, "asset": {"id": asset_id}}
        return None

    def get_by_name(self, name: str) -> Any:
        aid = self.by_name.get(name)
        return {"id": aid, "asset": {"id": aid}} if aid else None

    def get_by_adapter(self, adapter_id: str) -> Any:
        aid = self.by_adapter.get(adapter_id)
        return {"id": aid, "asset": {"id": aid}} if aid else None


@dataclass(frozen=True)
class _IncidentRow:
    incident_id: str
    fingerprint: str
    status: str = "closed"
    summary: str = ""
    evidence_ids: tuple[str, ...] = ()


@dataclass(frozen=True)
class _CorrelationRow:
    id: str
    left_key: str
    right_key: str
    relation: str = "recurs"
    support_count: int = 1


@dataclass(frozen=True)
class _RcaRow:
    id: str
    incident_id: str
    hypothesis: str
    evidence_ids: tuple[str, ...] = ("ev_1",)
    confidence: float | None = 0.7


@dataclass
class HermeticMemoryStore:
    """Test-only SqliteMemoryStore shape: list_by_fingerprint + typed rows."""

    incidents: dict[str, list[_IncidentRow]] = field(default_factory=dict)
    correlations: dict[str, list[_CorrelationRow]] = field(default_factory=dict)
    rca: dict[str, list[_RcaRow]] = field(default_factory=dict)

    def list_by_fingerprint(
        self, fingerprint: str, *, limit: int = 20
    ) -> Sequence[_IncidentRow]:
        return tuple(self.incidents.get(str(fingerprint), [])[: max(1, int(limit))])

    def list_correlations(
        self, key: str, *, limit: int = 50
    ) -> Sequence[_CorrelationRow]:
        return tuple(self.correlations.get(str(key), [])[: max(1, int(limit))])

    def list_rca(self, incident_id: str, *, limit: int = 20) -> Sequence[_RcaRow]:
        return tuple(self.rca.get(str(incident_id), [])[: max(1, int(limit))])


def _sample_twin_graph() -> HermeticTwinGraph:
    g = HermeticTwinGraph()
    for aid in ("asset_starlink", "asset_ccr2004", "asset_crs310", "asset_dns", "asset_plex"):
        g.add_node(aid)
    g.add_edge("asset_starlink", "asset_ccr2004")
    g.add_edge("asset_ccr2004", "asset_crs310")
    g.add_edge("asset_ccr2004", "asset_dns")
    g.add_edge("asset_dns", "asset_plex")
    return g


def _sample_registry() -> HermeticTwinRegistry:
    return HermeticTwinRegistry(
        by_name={
            "starlink": "asset_starlink",
            "ccr2004": "asset_ccr2004",
            "crs310": "asset_crs310",
            "dns": "asset_dns",
            "plex": "asset_plex",
        },
        by_adapter={"starlink_primary": "asset_starlink"},
    )


def _sample_memory_store() -> HermeticMemoryStore:
    store = HermeticMemoryStore()
    store.incidents["fp-wan-down"] = [
        _IncidentRow(
            incident_id="inc_wan_1",
            fingerprint="fp-wan-down",
            summary="starlink path loss",
            evidence_ids=("ev_wan_1",),
        )
    ]
    store.rca["inc_wan_1"] = [
        _RcaRow(id="rca_1", incident_id="inc_wan_1", hypothesis="upstream wan flap")
    ]
    store.incidents["drift:ccr2004:dns_servers"] = [
        _IncidentRow(
            incident_id="inc_drift_1",
            fingerprint="drift:ccr2004:dns_servers",
            summary="dns drift",
        ),
        _IncidentRow(
            incident_id="inc_drift_2",
            fingerprint="drift:ccr2004:dns_servers",
            summary="dns drift again",
        ),
    ]
    store.correlations["ccr2004:dns_servers"] = [
        _CorrelationRow(
            id="corr_dns_1",
            left_key="ccr2004:dns_servers",
            right_key="inc_drift_1",
            support_count=2,
        )
    ]
    return store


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

    def test_hidden_ok_requires_grafana_and_collector_true(self):
        with self.assertRaises(ValueError):
            HiddenProblemSurface(status="ok", grafana_available=False, collector_available=True)
        with self.assertRaises(ValueError):
            HiddenProblemSurface(status="ok", grafana_available=None, collector_available=True)
        with self.assertRaises(ValueError):
            HiddenProblemSurface(
                status="ok",
                grafana_available="false",  # type: ignore[arg-type]
                collector_available=True,
            )

    def test_path_loss_rejects_non_simulation(self):
        with self.assertRaises(ValueError):
            WanPathLossResult(
                wan_path="starlink",
                origin_asset_id=None,
                affected_asset_ids=(),
                cascading_depth=0,
                risk="unknown",
                readiness="unavailable",
                simulation_only=False,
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
        self.collector = _collector_for("ccr2004", "crs310", "unknown-site-box")
        self.svc = NetworkIntelligenceService(event_store=self.store, collector=self.collector)
        self.mutate = _CountingMutateProbe()
        self.restore = _CountingRestoreProbe()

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
        self.assertIs(brief.physical_writes, False)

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
        actions = {a.property_id: a.action for a in advisories}
        self.assertEqual(actions.get("fw_wan_in"), "blocked")
        self.assertEqual(actions.get("dns_servers"), "advisory")
        self.assertTrue(all(a.automatic_restore is False for a in advisories))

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

    def test_hidden_grafana_none_not_healthy(self):
        surface = self.svc.hidden_problems(
            grafana_available=None,
            collector_available=True,
            snapshot={"problems": [], "status": "ok", "fabricated": False},
            now=1_700_000_205.0,
        )
        self.assertEqual(surface.status, "grafana_unavailable")
        self.assertEqual(surface.problems, ())
        self.assertEqual(surface.reason, "grafana_availability_unknown")

    def test_hidden_string_false_not_available(self):
        surface = self.svc.hidden_problems(
            grafana_available="false",  # type: ignore[arg-type]
            collector_available=True,
            snapshot={"problems": [], "status": "ok"},
            now=1_700_000_206.0,
        )
        self.assertEqual(surface.status, "grafana_unavailable")
        self.assertEqual(surface.problems, ())

    def test_hidden_collector_unavailable(self):
        surface = self.svc.hidden_problems(
            grafana_available=True,
            collector_available=False,
            now=1_700_000_210.0,
        )
        self.assertEqual(surface.status, "collector_unavailable")
        self.assertEqual(surface.problems, ())

    def test_hidden_collector_none_not_healthy(self):
        surface = self.svc.hidden_problems(
            grafana_available=True,
            collector_available=None,
            snapshot={"problems": [], "status": "ok"},
            now=1_700_000_211.0,
        )
        self.assertEqual(surface.status, "collector_unavailable")
        self.assertEqual(surface.problems, ())

    def test_hidden_hunter_runs_when_monitoring_available(self):
        surface = self.svc.hidden_problems(
            grafana_available=True,
            collector_available=True,
            enrollment=[
                {
                    "detector_id": "dns1",
                    "kind": "dns_config_inconsistency",
                    "target": "technitium",
                }
            ],
            observations={
                "dns1": {
                    "evidence": True,
                    "observed": 1_700_000_220.0,
                    "dns1": "1.1.1.1",
                    "dns2": "8.8.8.8",
                    "dns1_fresh": True,
                    "dns2_fresh": True,
                }
            },
            now=1_700_000_220.0,
        )
        self.assertEqual(surface.status, "problems")
        self.assertGreaterEqual(len(surface.problems), 1)
        self.assertIs(surface.fabricated, False)

    def test_invent_refuse_topology(self):
        missing = self.svc.compose_topology(
            sites=_sites_enrollment()[:1],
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
                    "invented_data": True,
                },
                {
                    "identity": "crs310",
                    "site_id": "bernolakovo",
                    "kind": "switch",
                    "status": "observed",
                    "enrolled": True,
                },
                {
                    "identity": "unknown-site-box",
                    "site_id": "atlantis",
                    "kind": "switch",
                    "status": "observed",
                    "observed": True,
                },
            ],
            now=1_700_000_310.0,
        )
        ids = {n.identity for n in composed.nodes}
        self.assertIn("ccr2004", ids)
        self.assertIn("crs310", ids)
        self.assertNotIn("ghost", ids)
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
                    "type": "incident.evidence_pack",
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
        self.assertEqual(again["appended"], 1)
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
        self.assertTrue(hasattr(unwired, "path_loss_context"))
        ctx = unwired.path_loss_context(wan_path="bernolakovo-wan")
        self.assertEqual(ctx.readiness, "unavailable")
        self.assertEqual(ctx.evidence_ids, ())
        self.assertEqual(ctx.observed_path, "")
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

    def test_bootstrap_unwired_is_honest(self):
        svc = wire_network_intelligence()
        status = network_wiring_status()
        self.assertFalse(status["twin_wired"])
        self.assertFalse(status["memory_wired"])
        self.assertTrue(status["twin_package_present"])
        self.assertTrue(status["memory_package_present"])
        self.assertEqual(status["twin_status"], "unavailable")
        self.assertIs(status["production_go"], False)
        self.assertEqual(svc.path_loss_context(wan_path="starlink").readiness, "unavailable")
        self.assertTrue(
            all(s.readiness == "unavailable" for s in svc.dependency_surfaces())
        )


class Phase5Int002IntegrationTests(unittest.TestCase):
    """INT-002 — real #31/#30 shaped contracts, not production fakes."""

    def setUp(self):
        self.graph = _sample_twin_graph()
        self.registry = _sample_registry()
        self.assertTrue(twin_graph_contract_satisfied(self.graph))
        self.assertFalse(hasattr(self.graph, "resolve_asset"))
        self.twin = EvidenceTwinNetworkAdapter(self.graph, registry=self.registry)
        self.memory_store = _sample_memory_store()
        self.assertTrue(memory_store_contract_satisfied(self.memory_store))
        self.assertFalse(hasattr(self.memory_store, "list_incidents_by_fingerprint"))
        self.assertFalse(hasattr(self.memory_store, "list_drift_occurrences"))
        self.memory = EvidenceMemoryNetworkAdapter(
            self.memory_store,
            probe_fingerprints=("fp-wan-down",),
            probe_correlation_keys=("ccr2004:dns_servers",),
        )
        self.svc = wire_network_intelligence(
            twin_graph=self.graph,
            twin_registry=self.registry,
            memory_store=self.memory_store,
            probe_fingerprints=("fp-wan-down",),
            probe_correlation_keys=("ccr2004:dns_servers",),
        )

    def test_wan_path_loss_from_twin_graph(self):
        result = self.svc.path_loss_context(wan_path="starlink", now=10.0)
        self.assertEqual(result.origin_asset_id, "asset_starlink")
        self.assertIn("asset_plex", result.affected_asset_ids)
        self.assertGreaterEqual(result.cascading_depth, 1)
        self.assertIn(result.readiness, ("ready", "partial"))
        self.assertTrue(result.simulation_only)
        self.assertFalse(result.physical_writes)
        self.assertFalse(result.execution_authorization)
        self.assertTrue(result.evidence_ids)
        self.assertEqual(result.observed_path, "asset_starlink")

    def test_cross_device_cascade(self):
        result = self.svc.cascade_wan_context(origin="ccr2004", now=11.0)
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

    def test_dependency_surfaces_ready_when_evidence_present(self):
        before = {s.surface: s.readiness for s in self.svc.dependency_surfaces(now=15.0)}
        self.assertNotEqual(before["twin_path_loss_sim"], "ready")
        self.assertNotEqual(before["memory_wan_incident_retrieve"], "ready")
        self.svc.path_loss_context(wan_path="starlink", now=15.1)
        self.svc.cascade_wan_context(origin="ccr2004", now=15.2)
        self.svc.network_dependency_rca(
            incident_id="inc_net_1",
            symptom_asset_ids=("asset_dns", "asset_plex"),
            now=15.3,
        )
        self.svc.historical_wan_incidents(fingerprint="fp-wan-down", now=15.4)
        self.svc.config_drift_recurrence(
            device="ccr2004", property_id="dns_servers", now=15.5
        )
        surfaces = {s.surface: s.readiness for s in self.svc.dependency_surfaces(now=15.6)}
        self.assertEqual(surfaces["twin_path_loss_sim"], "ready")
        self.assertEqual(surfaces["twin_cascade_wan_context"], "ready")
        self.assertEqual(surfaces["network_dependency_rca"], "ready")
        self.assertEqual(surfaces["memory_drift_recurrence"], "ready")
        self.assertEqual(surfaces["memory_wan_incident_retrieve"], "ready")

    def test_missing_wan_path_stays_unavailable(self):
        result = self.svc.wan_path_loss(wan_path="atlantis-wan", now=16.0)
        self.assertEqual(result.readiness, "unavailable")
        self.assertEqual(result.affected_asset_ids, ())

    def test_empty_memory_surfaces_are_not_ready(self):
        empty = EvidenceMemoryNetworkAdapter(
            HermeticMemoryStore(),
            probe_fingerprints=("fp-wan-down",),
            probe_correlation_keys=("ccr2004:dns_servers",),
        )
        for row in empty.surface_status(now=17.0):
            self.assertNotEqual(row.readiness, "ready")
            self.assertEqual(row.readiness, "unavailable")

    def test_wired_memory_without_probe_is_partial_not_ready(self):
        wired = EvidenceMemoryNetworkAdapter(self.memory_store)
        for row in wired.surface_status(now=18.0):
            self.assertEqual(row.readiness, "partial")

    def test_isolated_nodes_are_partial_not_ready(self):
        graph = HermeticTwinGraph()
        graph.add_node("lonely")
        twin = EvidenceTwinNetworkAdapter(graph)
        for row in twin.surface_status(now=19.0):
            self.assertEqual(row.readiness, "partial")

    def test_cyclic_graph_does_not_hang_path_loss(self):
        graph = HermeticTwinGraph()
        graph.add_node("a")
        graph.add_node("b")
        graph.add_edge("a", "b")
        graph.add_edge("b", "a")
        twin = EvidenceTwinNetworkAdapter(graph)
        result = twin.path_loss_context(wan_path="a", now=20.0)
        self.assertEqual(result.readiness, "unavailable")
        self.assertEqual(result.reason, "twin_graph_cycle")
        self.assertEqual(result.affected_asset_ids, ())

    def test_incomplete_graph_is_unavailable_not_attribute_error(self):
        class Incomplete:
            def descendants(self, root: str) -> set[str]:
                return {root}

        adapter = twin_adapter_for(Incomplete())
        result = adapter.path_loss_context(wan_path="starlink")
        self.assertEqual(result.readiness, "unavailable")

    def test_wan_probe_does_not_ready_drift_surface(self):
        memory = EvidenceMemoryNetworkAdapter(
            self.memory_store,
            probe_fingerprints=("fp-wan-down",),
        )
        surfaces = {s.surface: s.readiness for s in memory.surface_status(now=21.0)}
        self.assertNotEqual(surfaces["memory_drift_recurrence"], "ready")
        self.assertNotEqual(surfaces["memory_wan_incident_retrieve"], "ready")


class Phase5AuditRemediaTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="infraops-p5-remedia-")
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "events.sqlite"
        self.db.touch()
        os.chmod(self.db, 0o600)
        self.store = SqliteEventStore(self.db)
        self.collector = _collector_for("ccr2004")
        self.svc = NetworkIntelligenceService(event_store=self.store, collector=self.collector)

    def test_invent_refuse_unflagged_string_and_dangling(self):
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
                    "identity": "ghost-invented",
                    "site_id": "bernolakovo",
                    "kind": "router",
                    "status": "observed",
                },
                {
                    "identity": "string-invented",
                    "site_id": "bernolakovo",
                    "kind": "router",
                    "status": "observed",
                    "observed": True,
                    "invented_data": "true",
                },
            ],
            now=1_700_000_800.0,
        )
        ids = {n.identity for n in composed.nodes}
        self.assertEqual(ids, {"ccr2004"})
        self.assertNotIn("ghost-invented", ids)
        self.assertNotIn("string-invented", ids)
        self.assertEqual(composed.links, ())
        for node in composed.nodes:
            self.assertNotEqual(node.evidence_class, "unknown")
            self.assertIs(node.invented_data, False)

    def test_eda_rejects_invalid_and_unattested_observed(self):
        bad = self.svc.project_and_rebuild(
            events=[
                {
                    "type": "network.collector_observation",
                    "subject": "x",
                    "evidence_class": "totally_made_up",
                    "payload": {"ok": True},
                    "idempotency_key": "bad-class",
                },
                {
                    "type": "wan.health_observation",
                    "subject": "starlink",
                    "evidence_class": "observed",
                    "payload": {"ok": True},
                    "idempotency_key": "unattested-observed",
                },
                {
                    "type": "drift.observe",
                    "subject": "ccr2004:dns",
                    "evidence_class": "observed",
                    "payload": {"observed": True, "evidence_ids": ["ev1"]},
                    "idempotency_key": "attested-observed",
                },
            ],
            now=1_700_000_810.0,
        )
        self.assertFalse(bad["ok"])
        self.assertEqual(bad["appended"], 0)
        self.assertGreaterEqual(bad["rejected"], 3)
        rebuilt = [
            e
            for e in self.store.iter_since(sequence=0)
            if str(e.get("type") or "") in {"network.collector_observation", "wan.health_observation", "drift.observe"}
        ]
        self.assertEqual(rebuilt, [])

    def test_repeated_compose_is_idempotent(self):
        kwargs = dict(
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
            now=1_700_000_820.0,
        )
        self.svc.compose_topology(**kwargs)
        self.svc.compose_topology(**kwargs)
        topology_events = [
            e
            for e in self.store.iter_since(sequence=0)
            if e.get("type") == "network.topology_compose"
        ]
        self.assertEqual(len(topology_events), 1)

    @unittest.skipIf(os.name == "nt", "WAN helper requires POSIX fcntl; mandatory on Linux")
    def test_independent_mutate_intercept(self):
        census = (
            "resolver.wan_controller_helper.apply",
            "resolver.wan_controller_helper.enable",
            "resolver.wan_controller_helper.write_accepted",
            "resolver.wan_controller_helper.ssh",
            "resolver.device_fencing.DeviceFence.compare_and_write",
            "resolver.fibaro_restart_helper.apply",
            "resolver.personal_automation.apply_infrastructure_profile",
        )
        calls: list[str] = []

        def _interceptor(name: str):
            def _inner(*_a: Any, **_k: Any) -> None:
                calls.append(name)
                raise RuntimeError("mutate_intercepted:" + name)

            return _inner

        patches = [patch(target, side_effect=_interceptor(target)) for target in census]
        for item in patches:
            item.start()
            self.addCleanup(item.stop)
        # Direct trip proves each census symbol is interceptable.
        import resolver.wan_controller_helper as wan_helper

        with self.assertRaises(RuntimeError):
            wan_helper.apply({})
        self.assertIn("resolver.wan_controller_helper.apply", calls)
        calls.clear()
        brief = self.svc.wan_brief(
            enrollment=[
                {
                    "id": "starlink_primary",
                    "role": "primary",
                    "wan_health_id": "starlink",
                    "interface": "ether1",
                    "marks": ["0x1"],
                }
            ],
            probes={"probes": [{"name": "starlink", "ok": True, "latency": 30}]},
            now=1_700_000_830.0,
        )
        advisories = self.svc.drift_advisories(
            enrollment=_drift_enrollment(),
            observed={"dns_servers": "1.1.1.1", "fw_wan_in": "drop"},
            approved={"dns_servers": "8.8.8.8", "fw_wan_in": "accept"},
            now=1_700_000_831.0,
        )
        self.svc.compose_topology(
            sites=_sites_enrollment(),
            observations=[
                {
                    "identity": "ccr2004",
                    "site_id": "bernolakovo",
                    "kind": "router",
                    "enrolled": True,
                    "evidence_class": "observed",
                }
            ],
            now=1_700_000_832.0,
        )
        self.assertEqual(calls, [])
        self.assertIs(brief.overwrites_multiwan_v10, False)
        self.assertIs(brief.physical_writes, False)
        self.assertTrue(all(a.automatic_restore is False for a in advisories))

    @patch("resolver.bootstrap.network_wiring._package_file_present", return_value=False)
    def test_absent_twin_memory_packages_stay_unavailable(self, package_present):
        status = network_wiring_status()
        self.assertFalse(status["twin_package_present"])
        self.assertFalse(status["memory_package_present"])
        unwired = wire_network_intelligence()
        self.assertEqual(
            unwired.path_loss_context(wan_path="starlink").readiness, "unavailable"
        )
        self.assertEqual(
            unwired.historical_wan_incidents(fingerprint="fp").readiness, "unavailable"
        )

    def test_caller_asserted_provenance_is_not_observed(self):
        composed = self.svc.compose_topology(
            sites=_sites_enrollment(),
            observations=[
                {
                    "identity": "claimed-box",
                    "site_id": "bernolakovo",
                    "kind": "router",
                    "status": "observed",
                    "enrolled": True,
                },
                {
                    "identity": "class-claim",
                    "site_id": "bernolakovo",
                    "kind": "switch",
                    "status": "observed",
                    "evidence_class": "observed",
                },
            ],
            now=1_700_000_840.0,
        )
        ids = {n.identity for n in composed.nodes}
        self.assertNotIn("claimed-box", ids)
        self.assertNotIn("class-claim", ids)
        self.assertEqual(composed.nodes, ())

    def test_fake_evidence_ids_are_not_observed(self):
        result = self.svc.project_and_rebuild(
            events=[
                {
                    "type": "network.collector_observation",
                    "subject": "ccr2004",
                    "evidence_class": "observed",
                    "payload": {"evidence_ids": ["fake-ev"], "observed": True},
                    "idempotency_key": "fake-ev",
                }
            ],
            now=1_700_000_850.0,
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["rejected"], 1)
        stored = [
            e
            for e in self.store.iter_since(sequence=0)
            if e.get("type") == "network.collector_observation"
        ]
        self.assertEqual(stored, [])

    def test_live_projection_does_not_stamp_observed_without_collector(self):
        bare = NetworkIntelligenceService(event_store=self.store)
        bare.wan_brief(
            enrollment=[
                {
                    "id": "starlink_primary",
                    "role": "primary",
                    "wan_health_id": "starlink",
                    "interface": "ether1",
                    "marks": ["0x1"],
                }
            ],
            probes={"probes": [{"name": "starlink", "ok": True, "latency": 30}]},
            now=1_700_000_860.0,
        )
        bare.drift_advisories(
            enrollment=_drift_enrollment(),
            observed={"dns_servers": "1.1.1.1"},
            approved={"dns_servers": "8.8.8.8"},
            now=1_700_000_861.0,
        )
        bare.hidden_problems(
            grafana_available=True,
            collector_available=True,
            snapshot={"status": "ok", "problems": [], "fabricated": False},
            now=1_700_000_862.0,
        )
        for event in self.store.iter_since(sequence=0):
            if event.get("type") in {
                "wan.policy_brief",
                "drift.property_advisory",
                "hidden.problem_snapshot",
            }:
                self.assertNotEqual(event.get("evidence_class"), "observed")

    def test_bootstrap_wires_honest_unwired_network(self):
        from resolver.bootstrap.wiring import bootstrap_application

        boot = bootstrap_application(environ={"INFRAOPS_DEPLOYMENT": "test"})
        self.assertIsNotNone(boot.network)
        self.assertIsNotNone(boot.network_wiring)
        self.assertTrue(boot.network_wiring["twin_package_present"])
        self.assertFalse(boot.network_wiring["twin_wired"])
        self.assertFalse(boot.network_wiring["memory_wired"])
        self.assertTrue(boot.network_wiring["memory_package_present"])
        self.assertEqual(
            boot.network.path_loss_context(wan_path="starlink").readiness,
            "unavailable",
        )
        self.assertIs(boot.network_wiring["production_go"], False)

    def test_echo_collector_does_not_admit_caller_named_identity(self):
        class EchoCollector:
            def collect(self, *, target: str) -> Mapping[str, Any]:
                return {
                    "identity": str(target),
                    "status": "observed",
                    "evidence": True,
                    "attested": True,
                }

            def list_observed(self) -> tuple[Mapping[str, Any], ...]:
                return ()

        svc = NetworkIntelligenceService(collector=EchoCollector())
        composed = svc.compose_topology(
            sites=_sites_enrollment(),
            observations=[
                {
                    "identity": "ghost-invented",
                    "site_id": "bernolakovo",
                    "kind": "router",
                    "status": "up",
                }
            ],
            now=1_700_000_870.0,
        )
        self.assertEqual(composed.nodes, ())
        self.assertNotIn("ghost-invented", {n.identity for n in composed.nodes})

    def test_http_consumes_bootstrapped_network_service(self):
        from resolver.bootstrap import agent_handler as ah
        from resolver.bootstrap.wiring import bootstrap_application

        boot = bootstrap_application(environ={"INFRAOPS_DEPLOYMENT": "test"})
        ah.bind_runtime_container(boot)
        body = ah.network_http_payload("/v1/network/intelligence")
        self.assertTrue(body["consumed_bootstrap_network"])
        self.assertEqual(body["path_loss"]["readiness"], "unavailable")
        self.assertEqual(body["twin_memory"], "unwired")
        self.assertIs(body["production_go"], False)
        self.assertIs(body["physical_writes"], False)
        wan = ah.network_http_payload("/wan-policy-brief")
        self.assertTrue(wan["consumed_bootstrap_network"])
        self.assertIs(wan["overwrites_multiwan_v10"], False)
        hidden = ah.network_http_payload("/hidden-problems")
        self.assertTrue(hidden["consumed_bootstrap_network"])
        self.assertEqual(hidden["status"], "grafana_unavailable")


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
